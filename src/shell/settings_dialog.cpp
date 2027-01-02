#include "settings_dialog.h"
#include "unmount_history_model.h"

#include "../runtime/config/adjacent_mount_registry.h"
#include "../runtime/config/mount_ux_helpers.h"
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
#include <cstring>
#include <atomic>
#include <cctype>
#include <cwctype>
#include <filesystem>
#include <fstream>
#include <memory>
#include <sstream>
#include <string>
#include <thread>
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

constexpr UINT WM_APP_UPDATE_CHECK_DONE = WM_APP + 101;
constexpr UINT WM_APP_UPDATE_APPLY_DONE = WM_APP + 102;
constexpr UINT WM_APP_DOCTOR_DONE       = WM_APP + 103;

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

void query_service_basic_state(const wchar_t *svc_name,
                               bool *installed_out,
                               bool *running_out) noexcept {
    if (installed_out) *installed_out = false;
    if (running_out) *running_out = false;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return;
    SC_HANDLE svc = OpenServiceW(scm, svc_name, SERVICE_QUERY_STATUS);
    if (svc) {
        if (installed_out) *installed_out = true;
        SERVICE_STATUS_PROCESS st{};
        DWORD needed = 0;
        if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO,
                                 reinterpret_cast<BYTE *>(&st), sizeof(st), &needed)) {
            if (running_out) *running_out = (st.dwCurrentState == SERVICE_RUNNING);
        }
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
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

bool run_process_capture_utf8(const std::wstring &exe,
                              const std::wstring &args,
                              const std::wstring &cwd,
                              DWORD timeout_ms,
                              std::string *output_out,
                              DWORD *exit_code_out) {
    if (output_out) output_out->clear();
    if (exit_code_out) *exit_code_out = 1;

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    HANDLE h_read = nullptr;
    HANDLE h_write = nullptr;
    if (!CreatePipe(&h_read, &h_write, &sa, 0)) {
        return false;
    }
    SetHandleInformation(h_read, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = h_write;
    si.hStdError = h_write;
    si.hStdInput = nullptr;

    PROCESS_INFORMATION pi{};
    std::wstring cmdline = L"\"" + exe + L"\"";
    if (!args.empty()) {
        cmdline += L" " + args;
    }
    std::vector<wchar_t> cmd_buf(cmdline.begin(), cmdline.end());
    cmd_buf.push_back(L'\0');

    const BOOL ok = CreateProcessW(
        exe.c_str(),
        cmd_buf.data(),
        nullptr,
        nullptr,
        TRUE,
        CREATE_NO_WINDOW,
        nullptr,
        cwd.empty() ? nullptr : cwd.c_str(),
        &si,
        &pi);
    CloseHandle(h_write);
    if (!ok) {
        CloseHandle(h_read);
        return false;
    }

    std::string buf;
    constexpr size_t kMaxCapture = 256 * 1024;
    char chunk[4096];
    DWORD got = 0;
    while (ReadFile(h_read, chunk, sizeof(chunk), &got, nullptr) && got > 0) {
        if (buf.size() < kMaxCapture) {
            const size_t take = std::min<size_t>(got, kMaxCapture - buf.size());
            buf.append(chunk, take);
        }
    }
    CloseHandle(h_read);

    const DWORD wait_rc = WaitForSingleObject(pi.hProcess, timeout_ms);
    DWORD rc = 1;
    if (wait_rc == WAIT_OBJECT_0) {
        GetExitCodeProcess(pi.hProcess, &rc);
    } else {
        TerminateProcess(pi.hProcess, 124);
        rc = 124;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    if (output_out) *output_out = std::move(buf);
    if (exit_code_out) *exit_code_out = rc;
    return true;
}

bool json_extract_string_field(const std::string &json, const char *key, std::string *out) {
    const std::string needle = std::string("\"") + key + "\"";
    size_t pos = json.find(needle);
    if (pos == std::string::npos) return false;
    pos += needle.size();
    while (pos < json.size() && std::isspace(static_cast<unsigned char>(json[pos]))) ++pos;
    if (pos >= json.size() || json[pos] != ':') return false;
    ++pos;
    while (pos < json.size() && std::isspace(static_cast<unsigned char>(json[pos]))) ++pos;
    if (pos >= json.size() || json[pos] != '"') return false;
    ++pos;
    std::string val;
    while (pos < json.size()) {
        const char c = json[pos++];
        if (c == '"') {
            if (out) *out = std::move(val);
            return true;
        }
        if (c == '\\' && pos < json.size()) {
            const char esc = json[pos++];
            switch (esc) {
            case '"':  val.push_back('"'); break;
            case '\\': val.push_back('\\'); break;
            case '/':  val.push_back('/'); break;
            case 'n':  val.push_back('\n'); break;
            case 'r':  val.push_back('\r'); break;
            case 't':  val.push_back('\t'); break;
            default:   val.push_back(esc); break;
            }
        } else {
            val.push_back(c);
        }
    }
    return false;
}

bool json_extract_bool_field(const std::string &json, const char *key, bool *out) {
    const std::string needle = std::string("\"") + key + "\"";
    size_t pos = json.find(needle);
    if (pos == std::string::npos) return false;
    pos += needle.size();
    while (pos < json.size() && std::isspace(static_cast<unsigned char>(json[pos]))) ++pos;
    if (pos >= json.size() || json[pos] != ':') return false;
    ++pos;
    while (pos < json.size() && std::isspace(static_cast<unsigned char>(json[pos]))) ++pos;
    if (json.compare(pos, 4, "true") == 0) {
        if (out) *out = true;
        return true;
    }
    if (json.compare(pos, 5, "false") == 0) {
        if (out) *out = false;
        return true;
    }
    return false;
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

struct TextViewerParams final {
    std::wstring title;
    std::wstring body;
    HFONT font = nullptr;
    int dpi = 96;
};

LRESULT CALLBACK text_viewer_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE: {
        auto *cs = reinterpret_cast<CREATESTRUCTW *>(lp);
        auto *p = reinterpret_cast<TextViewerParams *>(cs->lpCreateParams);
        RECT rc{};
        GetClientRect(hwnd, &rc);
        const int pad = MulDiv(10, p->dpi, 96);
        const int btn_h = MulDiv(28, p->dpi, 96);
        const int btn_w = MulDiv(84, p->dpi, 96);
        HWND edt = CreateWindowExW(
            WS_EX_CLIENTEDGE, L"EDIT", p->body.c_str(),
            WS_CHILD | WS_VISIBLE | WS_VSCROLL | WS_HSCROLL |
                ES_MULTILINE | ES_AUTOVSCROLL | ES_AUTOHSCROLL | ES_READONLY,
            pad, pad, rc.right - 2 * pad, rc.bottom - 3 * pad - btn_h,
            hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(2001)),
            GetModuleHandleW(nullptr), nullptr);
        if (edt && p->font) SendMessageW(edt, WM_SETFONT, reinterpret_cast<WPARAM>(p->font), TRUE);
        HWND btn = CreateWindowExW(
            0, L"BUTTON", L"OK",
            WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON | WS_TABSTOP,
            rc.right - pad - btn_w, rc.bottom - pad - btn_h, btn_w, btn_h,
            hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDOK)),
            GetModuleHandleW(nullptr), nullptr);
        if (btn && p->font) SendMessageW(btn, WM_SETFONT, reinterpret_cast<WPARAM>(p->font), TRUE);
        return 0;
    }
    case WM_COMMAND:
        if (LOWORD(wp) == IDOK || LOWORD(wp) == IDCANCEL) {
            DestroyWindow(hwnd);
            return 0;
        }
        break;
    case WM_CLOSE:
        DestroyWindow(hwnd);
        return 0;
    default:
        break;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

void show_text_viewer_modal(HWND owner,
                            const std::wstring &title,
                            const std::wstring &body_utf16,
                            int dpi,
                            bool zh) {
    static bool registered = false;
    const wchar_t *kCls = L"PlyFSTextViewerClassV1";
    if (!registered) {
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = text_viewer_proc;
        wc.hInstance = GetModuleHandleW(nullptr);
        wc.hCursor = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512));
        wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
        wc.lpszClassName = kCls;
        RegisterClassExW(&wc);
        registered = true;
    }
    // Convert LF to CRLF for Win32 EDIT control
    std::wstring crlf;
    crlf.reserve(body_utf16.size() + 64);
    for (size_t i = 0; i < body_utf16.size(); ++i) {
        if (body_utf16[i] == L'\n' && (i == 0 || body_utf16[i - 1] != L'\r')) {
            crlf.push_back(L'\r');
        }
        crlf.push_back(body_utf16[i]);
    }
    LOGFONTW lf{};
    lf.lfHeight = -MulDiv(9, dpi, 72);
    lf.lfWeight = FW_NORMAL;
    wcscpy_s(lf.lfFaceName, zh ? L"Consolas" : L"Consolas");
    HFONT mono = CreateFontIndirectW(&lf);

    TextViewerParams params{title, crlf, mono, dpi};
    const int w = MulDiv(660, dpi, 96);
    const int h = MulDiv(440, dpi, 96);
    RECT owner_rc{};
    GetWindowRect(owner, &owner_rc);
    const int x = owner_rc.left + ((owner_rc.right - owner_rc.left) - w) / 2;
    const int y = owner_rc.top + ((owner_rc.bottom - owner_rc.top) - h) / 2;

    EnableWindow(owner, FALSE);
    HWND dlg = CreateWindowExW(
        WS_EX_DLGMODALFRAME, kCls, title.c_str(),
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
        std::max(0, x), std::max(0, y), w, h,
        owner, nullptr, GetModuleHandleW(nullptr), &params);
    if (dlg) {
        MSG msg{};
        while (IsWindow(dlg) && GetMessageW(&msg, nullptr, 0, 0) > 0) {
            if (msg.message == WM_KEYDOWN && msg.wParam == VK_ESCAPE) {
                DestroyWindow(dlg);
                continue;
            }
            if (!IsDialogMessageW(dlg, &msg)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }
    EnableWindow(owner, TRUE);
    SetForegroundWindow(owner);
    if (mono) DeleteObject(mono);
}

// Control IDs for native Win32 3-Tab Settings Window
enum ControlId : int {
    IDC_TAB_MAIN       = 1000,

    // Tab 0: General & Engine
    IDC_LBL_WINFSP_VAL = 1001,
    IDC_LBL_DOKAN_VAL  = 1002,
    IDC_LBL_PROJFS_VAL = 1003,
    IDC_CMB_FRONTEND   = 1004,
    IDC_BTN_REFRESH    = 1005,
    IDC_BTN_DOCTOR     = 1006,
    IDC_BTN_CLEAR_Q    = 1007,

    IDC_LBL_VER_VAL    = 1021,
    IDC_LBL_SVC_VAL    = 1022,
    IDC_LBL_BROKER_VAL = 1023,
    IDC_LBL_AUTOUPD_V  = 1024,

    // Tab 1: Cache & History
    IDC_CMB_PROFILE    = 1101,
    IDC_EDT_TTL        = 1102,
    IDC_EDT_BLOCK_MB   = 1103,
    IDC_EDT_CACHE_DIR  = 1104,
    IDC_BTN_BROWSE_DIR = 1105,
    IDC_EDT_CACHE_MB   = 1106,

    IDC_LST_HISTORY    = 1251,
    IDC_LBL_HIST_STAT  = 1252,
    IDC_BTN_HIST_REF   = 1253,
    IDC_BTN_HIST_RMNT  = 1254,
    IDC_BTN_HIST_SLVG  = 1255,

    // Tab 2: Updates & Security
    IDC_LBL_UPD_CUR    = 1219,
    IDC_LBL_UPD_STAT   = 1220,
    IDC_CMB_UPD_MODE   = 1221,
    IDC_CMB_UPD_CHAN   = 1222,
    IDC_EDT_UPD_HOURS  = 1224,
    IDC_CHK_UPD_DRV    = 1225,
    IDC_BTN_CHECK_UPD  = 1223,
    IDC_BTN_APPLY_UPD  = 1226,
    IDC_BTN_REL_NOTES  = 1227,

    IDC_CHK_UNSIGNED   = 1201,

    // Tab 3: Active Mounts (also reused in Uninstall Check mode)
    IDC_LBL_UNINST_BANNER = 1270,
    IDC_LV_MOUNTS         = 1271,
    IDC_LBL_MNT_STAT      = 1272,
    IDC_BTN_MNT_REF       = 1273,
    IDC_BTN_MNT_OPEN      = 1274,
    IDC_BTN_MNT_UMNT      = 1275,
    IDC_BTN_MNT_UMNT_ALL  = 1276,
    IDC_BTN_MNT_QUICK     = 1277,
    IDC_CMB_MNT_FILTER    = 1278,
    IDC_BTN_MNT_COPY      = 1279,

    // Bottom Action Bar
    IDC_BTN_RESET      = 1301,
    IDC_BTN_OPEN_DIR   = 1302,
    IDC_BTN_SAVE_USER  = 1303,
    IDC_BTN_SAVE_SYS   = 1304,
    IDC_BTN_CLOSE      = 1305,

    // Uninstall Mode Bottom Bar
    IDC_BTN_UNINST_UMNT_CONT = 1311,
    IDC_BTN_UNINST_CONT      = 1312,
    IDC_BTN_UNINST_CANCEL    = 1313,
};

struct AsyncUpdateApplyPayload final {
    bool launched = false;
    DWORD exit_code = 1;
    std::string output;
};

struct AsyncDoctorPayload final {
    bool launched = false;
    DWORD exit_code = 1;
    std::string output;
};

std::wstring quote_cli_arg_settings(const std::wstring &arg) {
    std::wstring s = arg;
    while (s.size() > 3 && s.back() == L'\\') s.pop_back();
    if (!s.empty() && s.back() == L'\\') s.push_back(L'\\');
    return L"\"" + s + L"\"";
}

std::wstring resolve_active_mounts_tsv_path() {
    PWSTR local_app = nullptr;
    std::wstring root;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &local_app)) && local_app) {
        root = local_app;
        CoTaskMemFree(local_app);
    }
    if (root.empty()) {
        wchar_t buf[MAX_PATH + 1]{};
        const DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", buf, MAX_PATH);
        if (n > 0 && n < MAX_PATH) root.assign(buf, n);
    }
    if (root.empty()) return {};
    if (root.back() != L'\\') root.push_back(L'\\');
    return root + L"PlyFS\\runtime\\active-mounts.v1.tsv";
}

std::vector<plyfs::ux::ActiveMountEntry> load_active_mounts_live(const std::wstring &product_dir) {
    if (!product_dir.empty()) {
        std::string out;
        DWORD rc = 0;
        (void)run_process_capture_utf8(product_dir + L"\\plyfs.exe", L"ls", product_dir, 15000, &out, &rc);
    }
    const std::wstring tsv = resolve_active_mounts_tsv_path();
    if (tsv.empty()) return {};
    HANDLE h = CreateFileW(tsv.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return {};
    std::string content;
    char buf[4096];
    DWORD got = 0;
    while (ReadFile(h, buf, sizeof(buf), &got, nullptr) && got > 0) {
        if (content.size() < 4 * 1024 * 1024) content.append(buf, got);
    }
    CloseHandle(h);
    return plyfs::ux::parse_active_mounts_tsv(content);
}

struct SettingsDialogState final {
    std::wstring product_dir;
    bool zh = false;
    bool elevated = false;
    int initial_tab = 0;
    bool uninstall_mode = false;
    int dialog_exit_code = 0;
    int dpi = 96;
    HFONT font = nullptr;
    HFONT font_bold = nullptr;
    bool suppress_profile_sync = false;
    int active_tab = 0;
    std::vector<HWND> tab_ctrls[4];
    std::shared_ptr<std::atomic<HWND>> alive_hwnd;

    plyfs::config::PlyfsConfig system_cfg;
    plyfs::config::PlyfsConfig working_cfg;
    std::vector<std::string> frontend_values;
    std::vector<UnmountHistoryEntry> history_entries;
    std::vector<plyfs::ux::ActiveMountEntry> active_mounts;
    std::vector<plyfs::ux::ActiveMountEntry> visible_mounts;

    bool update_busy = false;
    bool update_available = false;
    std::string latest_version;
    std::string release_notes_url;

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

    void switch_tab(int idx) {
        if (idx < 0 || idx > 3) return;
        active_tab = idx;
        for (int t = 0; t < 4; ++t) {
            const int show = (t == idx) ? SW_SHOW : SW_HIDE;
            for (HWND c : tab_ctrls[t]) {
                if (c) ShowWindow(c, show);
            }
        }
    }

    void refresh_driver_and_runtime_labels(HWND hwnd) {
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

        const auto rt = probe_settings_runtime_summary(product_dir);
        const std::wstring ver_disp = rt.plyfs_version.empty()
            ? L"unknown"
            : (L"v" + rt.plyfs_version);
        SetWindowTextW(ctrl(hwnd, IDC_LBL_VER_VAL), ver_disp.c_str());
        const std::wstring upd_cur = (zh ? L"\u5f53\u524d\u7248\u672c\uff1a" : L"Current Version: ") + ver_disp;
        SetWindowTextW(ctrl(hwnd, IDC_LBL_UPD_CUR), upd_cur.c_str());

        auto fmt_svc = [&](bool inst, bool run) -> std::wstring {
            if (!inst) return zh ? L"\u672a\u5b89\u88c5" : L"Not installed";
            if (run) return zh ? L"\u8fd0\u884c\u4e2d" : L"Running";
            return zh ? L"\u5df2\u5b89\u88c5\uff08\u672a\u8fd0\u884c\uff09" : L"Installed (stopped)";
        };
        SetWindowTextW(ctrl(hwnd, IDC_LBL_SVC_VAL),
                       fmt_svc(rt.plyfs_svc_installed, rt.plyfs_svc_running).c_str());
        SetWindowTextW(ctrl(hwnd, IDC_LBL_BROKER_VAL),
                       fmt_svc(rt.broker_svc_installed, rt.broker_svc_running).c_str());

        std::wstring au_txt;
        if (rt.autoupdate_task_registered) {
            au_txt = (system_cfg.update_mode == "auto")
                ? (zh ? L"\u5df2\u542f\u7528\uff08PlyFS-AutoUpdate \u5df2\u6ce8\u518c\uff0c\u7cfb\u7edf\u6a21\u5f0f=auto\uff09"
                      : L"Active (PlyFS-AutoUpdate registered, system mode=auto)")
                : (zh ? L"\u4efb\u52a1\u5df2\u6ce8\u518c\uff08\u7cfb\u7edf\u914d\u7f6e\u6a21\u5f0f="
                      : L"Task registered (system mode=") +
                  utf8_to_wide(system_cfg.update_mode) + (zh ? L"\uff09" : L")");
        } else {
            au_txt = zh ? L"\u672a\u6ce8\u518c\uff08\u53ef\u901a\u8fc7\u5b89\u88c5\u5305\u52fe\u9009\u514d UAC \u81ea\u52a8\u66f4\u65b0\u542f\u7528\uff09"
                        : L"Not registered (enable via installer zero-UAC auto-update task)";
        }
        SetWindowTextW(ctrl(hwnd, IDC_LBL_AUTOUPD_V), au_txt.c_str());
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
        SetWindowTextW(ctrl(hwnd, IDC_EDT_UPD_HOURS),
                       std::to_wstring(cfg.update_check_interval_hours).c_str());
        SendMessageW(ctrl(hwnd, IDC_CHK_UPD_DRV), BM_SETCHECK,
                     cfg.update_auto_driver ? BST_CHECKED : BST_UNCHECKED, 0);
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

        const std::string hrs_s = wide_to_utf8(get_text(hwnd, IDC_EDT_UPD_HOURS));
        if (!plyfs::config::set_config_key_value("update.check_interval_hours", hrs_s, &cfg, false, &key_err)) {
            if (err_msg) *err_msg = utf8_to_wide(key_err);
            return false;
        }
        cfg.update_auto_driver =
            SendMessageW(ctrl(hwnd, IDC_CHK_UPD_DRV), BM_GETCHECK, 0, 0) == BST_CHECKED;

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
                : L"\n\nNote: 'Allow unsigned driver DLL' only takes effect in system config; click 'Apply to System'.";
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
        refresh_driver_and_runtime_labels(hwnd);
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
        const std::wstring cwd = product_dir;
        auto alive = alive_hwnd;
        EnableWindow(ctrl(hwnd, IDC_BTN_DOCTOR), FALSE);
        std::thread([exe, cwd, alive]() {
            auto *res = new AsyncDoctorPayload();
            res->launched = run_process_capture_utf8(
                exe, L"doctor", cwd, 30000, &res->output, &res->exit_code);
            HWND target = alive ? alive->load() : nullptr;
            if (!target || !PostMessageW(target, WM_APP_DOCTOR_DONE, 0, reinterpret_cast<LPARAM>(res))) {
                delete res;
            }
        }).detach();
    }

    void on_doctor_done(HWND hwnd, AsyncDoctorPayload *res) {
        std::unique_ptr<AsyncDoctorPayload> guard(res);
        EnableWindow(ctrl(hwnd, IDC_BTN_DOCTOR), TRUE);
        if (!res || !res->launched) {
            MessageBoxW(hwnd,
                        zh ? L"\u65e0\u6cd5\u542f\u52a8 plyfs.exe doctor\u3002"
                           : L"Failed to launch plyfs.exe doctor.",
                        L"PlyFS", MB_OK | MB_ICONERROR);
            return;
        }
        const std::wstring body = res->output.empty()
            ? (zh ? L"\uff08\u65e0\u8f93\u51fa\uff09" : L"(no output)")
            : utf8_to_wide(res->output);
        show_text_viewer_modal(
            hwnd,
            zh ? L"PlyFS \u73af\u5883\u8bca\u65ad (doctor)" : L"PlyFS Doctor Report",
            body, dpi, zh);
    }

    void on_check_update(HWND hwnd) {
        if (update_busy) return;
        update_busy = true;
        EnableWindow(ctrl(hwnd, IDC_BTN_CHECK_UPD), FALSE);
        EnableWindow(ctrl(hwnd, IDC_BTN_APPLY_UPD), FALSE);
        SetWindowTextW(
            ctrl(hwnd, IDC_LBL_UPD_STAT),
            zh ? L"\u6b63\u5728\u68c0\u67e5\u66f4\u65b0\uff08Ed25519 \u7b7e\u540d\u6821\u9a8c\uff09..."
               : L"Checking for updates (Ed25519 verification)...");

        const std::wstring exe = product_dir + L"\\plyfs.exe";
        const std::wstring cwd = product_dir;
        auto alive = alive_hwnd;
        std::thread([exe, cwd, alive]() {
            auto *res = new UpdateCheckResult();
            std::string out;
            DWORD rc = 1;
            if (!run_process_capture_utf8(exe, L"update --check --json", cwd, 30000, &out, &rc)) {
                res->ok = false;
                res->decision = "error";
                res->reason = "failed to launch plyfs.exe";
            } else if (!parse_update_check_json(out, res)) {
                res->ok = false;
                res->decision = "error";
                res->reason = out.empty() ? ("exit code " + std::to_string(rc)) : out;
            }
            HWND target = alive ? alive->load() : nullptr;
            if (!target || !PostMessageW(target, WM_APP_UPDATE_CHECK_DONE, 0, reinterpret_cast<LPARAM>(res))) {
                delete res;
            }
        }).detach();
    }

    void on_update_check_done(HWND hwnd, UpdateCheckResult *res) {
        std::unique_ptr<UpdateCheckResult> guard(res);
        update_busy = false;
        EnableWindow(ctrl(hwnd, IDC_BTN_CHECK_UPD), TRUE);
        if (!res) return;

        release_notes_url = res->release_notes_url;
        EnableWindow(ctrl(hwnd, IDC_BTN_REL_NOTES), !release_notes_url.empty() ? TRUE : FALSE);

        if (res->ok && res->decision == "update_available") {
            update_available = true;
            latest_version = res->latest_version;
            EnableWindow(ctrl(hwnd, IDC_BTN_APPLY_UPD), TRUE);
            std::wstring status =
                (zh ? L"\u53d1\u73b0\u65b0\u7248\u672c v" : L"Update available: v") +
                utf8_to_wide(res->latest_version) +
                (zh ? L"\uff08\u5f53\u524d v" : L" (current v") +
                utf8_to_wide(res->current_version) + L")";
            if (!res->verified_key_id.empty()) {
                status += (zh ? L" [Ed25519: " : L" [Ed25519: ") +
                          utf8_to_wide(res->verified_key_id) + L"]";
            }
            if (res->requires_driver_upgrade) {
                status += zh ? L" \u00b7 \u542b\u9a71\u52a8\u66f4\u65b0" : L" - driver update";
            }
            SetWindowTextW(ctrl(hwnd, IDC_LBL_UPD_STAT), status.c_str());

            const std::wstring prompt =
                status +
                (zh ? L"\n\n\u662f\u5426\u7acb\u5373\u4e0b\u8f7d\u3001\u9a8c\u7b7e\u5e76\u5b89\u88c5\u6b64\u66f4\u65b0\uff1f"
                    : L"\n\nDownload, verify, and install this update now?");
            if (MessageBoxW(hwnd, prompt.c_str(), L"PlyFS", MB_YESNO | MB_ICONQUESTION) == IDYES) {
                on_apply_update(hwnd);
            }
            return;
        }

        update_available = false;
        latest_version.clear();
        EnableWindow(ctrl(hwnd, IDC_BTN_APPLY_UPD), FALSE);

        if (res->ok && (res->decision == "up_to_date" || res->decision == "ignored")) {
            std::wstring status =
                (zh ? L"\u5f53\u524d\u5df2\u662f\u6700\u65b0\u7248\u672c v" : L"Already up to date (v") +
                utf8_to_wide(res->current_version.empty() ? res->latest_version : res->current_version) +
                (zh ? L"" : L")");
            if (!res->verified_key_id.empty()) {
                status += (zh ? L"\uff08Ed25519 \u9a8c\u7b7e: " : L" [Ed25519: ") +
                          utf8_to_wide(res->verified_key_id) + (zh ? L"\uff09" : L"]");
            }
            SetWindowTextW(ctrl(hwnd, IDC_LBL_UPD_STAT), status.c_str());
        } else {
            std::string reason = res->reason;
            if (reason.size() > 160) reason.resize(160);
            std::wstring status =
                (zh ? L"\u68c0\u67e5\u66f4\u65b0\u5931\u8d25\uff1a" : L"Update check failed: ") +
                utf8_to_wide(reason);
            SetWindowTextW(ctrl(hwnd, IDC_LBL_UPD_STAT), status.c_str());
        }
    }

    void on_apply_update(HWND hwnd) {
        if (update_busy) return;
        update_busy = true;
        EnableWindow(ctrl(hwnd, IDC_BTN_CHECK_UPD), FALSE);
        EnableWindow(ctrl(hwnd, IDC_BTN_APPLY_UPD), FALSE);
        SetWindowTextW(
            ctrl(hwnd, IDC_LBL_UPD_STAT),
            zh ? L"\u6b63\u5728\u4e0b\u8f7d\u3001Ed25519 \u9a8c\u7b7e\u5e76\u5b89\u88c5\u66f4\u65b0\uff0c\u8bf7\u7a0d\u5019..."
               : L"Downloading, verifying, and installing update...");

        const std::wstring exe = product_dir + L"\\plyfs.exe";
        const std::wstring cwd = product_dir;
        const bool is_admin = elevated;
        auto alive = alive_hwnd;
        std::thread([exe, cwd, is_admin, alive]() {
            auto *res = new AsyncUpdateApplyPayload();
            if (is_admin) {
                res->launched = run_process_capture_utf8(
                    exe, L"update --yes", cwd, 300000, &res->output, &res->exit_code);
            } else {
                SHELLEXECUTEINFOW sei{};
                sei.cbSize = sizeof(sei);
                sei.fMask = SEE_MASK_NOCLOSEPROCESS;
                sei.hwnd = alive ? alive->load() : nullptr;
                sei.lpVerb = L"runas";
                sei.lpFile = exe.c_str();
                sei.lpParameters = L"update --yes";
                sei.lpDirectory = cwd.empty() ? nullptr : cwd.c_str();
                sei.nShow = SW_HIDE;
                if (ShellExecuteExW(&sei)) {
                    res->launched = true;
                    if (sei.hProcess) {
                        WaitForSingleObject(sei.hProcess, 300000);
                        DWORD rc = 1;
                        GetExitCodeProcess(sei.hProcess, &rc);
                        CloseHandle(sei.hProcess);
                        res->exit_code = rc;
                    } else {
                        res->exit_code = 0;
                    }
                } else {
                    res->launched = false;
                    res->output = "UAC cancelled or launch failed";
                }
            }
            HWND target = alive ? alive->load() : nullptr;
            if (!target || !PostMessageW(target, WM_APP_UPDATE_APPLY_DONE, 0, reinterpret_cast<LPARAM>(res))) {
                delete res;
            }
        }).detach();
    }

    void on_update_apply_done(HWND hwnd, AsyncUpdateApplyPayload *res) {
        std::unique_ptr<AsyncUpdateApplyPayload> guard(res);
        update_busy = false;
        EnableWindow(ctrl(hwnd, IDC_BTN_CHECK_UPD), TRUE);
        if (!res || !res->launched) {
            EnableWindow(ctrl(hwnd, IDC_BTN_APPLY_UPD), update_available ? TRUE : FALSE);
            SetWindowTextW(
                ctrl(hwnd, IDC_LBL_UPD_STAT),
                zh ? L"\u66f4\u65b0\u5df2\u53d6\u6d88\u6216\u672a\u83b7\u5f97\u7ba1\u7406\u5458\u6388\u6743\u3002"
                   : L"Update cancelled or elevation declined.");
            return;
        }
        if (res->exit_code == 0) {
            update_available = false;
            EnableWindow(ctrl(hwnd, IDC_BTN_APPLY_UPD), FALSE);
            refresh_driver_and_runtime_labels(hwnd);
            const std::wstring msg = zh
                ? L"\u66f4\u65b0\u5df2\u5b8c\u6210\uff01\u5efa\u8bae\u91cd\u65b0\u6253\u5f00\u8bbe\u7f6e\u7a97\u53e3\u4ee5\u52a0\u8f7d\u6700\u65b0\u754c\u9762\u3002"
                : L"Update completed! Reopen Settings to use the updated build.";
            SetWindowTextW(ctrl(hwnd, IDC_LBL_UPD_STAT), msg.c_str());
            MessageBoxW(hwnd, msg.c_str(), L"PlyFS", MB_OK | MB_ICONINFORMATION);
        } else {
            EnableWindow(ctrl(hwnd, IDC_BTN_APPLY_UPD), update_available ? TRUE : FALSE);
            std::wstring msg =
                (zh ? L"\u66f4\u65b0\u5931\u8d25\uff08\u9000\u51fa\u7801 " : L"Update failed (exit code ") +
                std::to_wstring(res->exit_code) + (zh ? L"\uff09" : L")");
            SetWindowTextW(ctrl(hwnd, IDC_LBL_UPD_STAT), msg.c_str());
            if (!res->output.empty()) {
                std::string tail = res->output.size() > 400
                    ? res->output.substr(res->output.size() - 400)
                    : res->output;
                msg += L"\n\n" + utf8_to_wide(tail);
            }
            MessageBoxW(hwnd, msg.c_str(), L"PlyFS", MB_OK | MB_ICONWARNING);
        }
    }

    void on_open_release_notes(HWND hwnd) {
        if (release_notes_url.empty()) return;
        const std::wstring url = utf8_to_wide(release_notes_url);
        ShellExecuteW(hwnd, L"open", url.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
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
        return wide_to_utf8(w);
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

    plyfs::ux::MountFilterKind current_mount_filter(HWND hwnd) const {
        if (uninstall_mode) return plyfs::ux::MountFilterKind::All;
        HWND cmb = ctrl(hwnd, IDC_CMB_MNT_FILTER);
        if (!cmb) return plyfs::ux::MountFilterKind::All;
        const LRESULT sel = SendMessageW(cmb, CB_GETCURSEL, 0, 0);
        if (sel == 1) return plyfs::ux::MountFilterKind::Temporary;
        if (sel == 2) return plyfs::ux::MountFilterKind::Persistent;
        if (sel == 3) return plyfs::ux::MountFilterKind::Remote;
        return plyfs::ux::MountFilterKind::All;
    }

    void sync_mount_selection_buttons(HWND hwnd) {
        const auto *sel = selected_active_mount(hwnd);
        const BOOL has_sel = sel ? TRUE : FALSE;
        if (HWND b = ctrl(hwnd, IDC_BTN_MNT_OPEN)) EnableWindow(b, has_sel);
        if (HWND b = ctrl(hwnd, IDC_BTN_MNT_COPY)) EnableWindow(b, has_sel);
        if (HWND b = ctrl(hwnd, IDC_BTN_MNT_UMNT)) {
            EnableWindow(b, has_sel);
            const bool is_pinned = (sel && sel->lifetime == "persistent");
            SetWindowTextW(b, is_pinned
                ? (zh ? L"\u5378\u8f7d/\u53d6\u6d88\u56fa\u5b9a" : L"Unmount/Unpin")
                : (zh ? L"\u5378\u8f7d\u9009\u4e2d" : L"Unmount"));
        }
        if (HWND b = ctrl(hwnd, IDC_BTN_MNT_UMNT_ALL)) {
            EnableWindow(b, active_mounts.empty() ? FALSE : TRUE);
        }
    }

    void populate_active_mounts_listview(HWND hwnd) {
        const auto flt = current_mount_filter(hwnd);
        visible_mounts = plyfs::ux::filter_active_mounts(active_mounts, flt);
        HWND lv = ctrl(hwnd, IDC_LV_MOUNTS);
        if (lv) {
            SendMessageW(lv, LVM_DELETEALLITEMS, 0, 0);
            auto set_sub = [lv](int row, int col, std::wstring &val) {
                LVITEMW sub{};
                sub.iSubItem = col;
                sub.pszText = val.data();
                SendMessageW(lv, LVM_SETITEMTEXTW, static_cast<WPARAM>(row), reinterpret_cast<LPARAM>(&sub));
            };
            for (size_t i = 0; i < visible_mounts.size(); ++i) {
                const auto &e = visible_mounts[i];
                std::wstring mp = utf8_to_wide(e.mount_point);
                std::wstring src = utf8_to_wide(plyfs::ux::redact_source_credentials_utf8(e.source));
                std::wstring kind;
                if (e.lifetime == "persistent") {
                    kind = zh ? L"\u56fa\u5b9a" : L"Pinned";
                } else if (plyfs::ux::is_remote_url_utf8(e.source)) {
                    kind = zh ? L"\u8fdc\u7a0b" : L"Remote";
                } else {
                    kind = zh ? L"\u4e34\u65f6" : L"Temp";
                }
                std::wstring short_id = utf8_to_wide(e.mount_id.size() > 8 ? e.mount_id.substr(0, 8) : e.mount_id);

                LVITEMW item{};
                item.mask = LVIF_TEXT;
                item.iItem = static_cast<int>(i);
                item.pszText = mp.data();
                SendMessageW(lv, LVM_INSERTITEMW, 0, reinterpret_cast<LPARAM>(&item));
                set_sub(static_cast<int>(i), 1, src);
                set_sub(static_cast<int>(i), 2, kind);
                set_sub(static_cast<int>(i), 3, short_id);
            }
            if (!visible_mounts.empty()) {
                LVITEMW sel{};
                sel.stateMask = LVIS_SELECTED | LVIS_FOCUSED;
                sel.state = LVIS_SELECTED | LVIS_FOCUSED;
                SendMessageW(lv, LVM_SETITEMSTATE, 0, reinterpret_cast<LPARAM>(&sel));
            }
        }
        sync_mount_selection_buttons(hwnd);
        if (HWND stat = ctrl(hwnd, IDC_LBL_MNT_STAT)) {
            std::wstring msg;
            if (active_mounts.empty()) {
                msg = zh ? L"\u5f53\u524d\u6ca1\u6709\u6d3b\u8dc3\u6302\u8f7d\u3002"
                         : L"No active mounts.";
            } else if (visible_mounts.size() != active_mounts.size()) {
                msg = zh
                    ? (L"\u5df2\u7b5b\u9009\u663e\u793a " + std::to_wstring(visible_mounts.size()) +
                       L" / " + std::to_wstring(active_mounts.size()) +
                       L" \u4e2a\u6302\u8f7d\uff08\u53cc\u51fb\u6253\u5f00\u76ee\u5f55\uff09")
                    : (L"Showing " + std::to_wstring(visible_mounts.size()) + L" of " +
                       std::to_wstring(active_mounts.size()) +
                       L" active mount(s) (double-click to open)");
            } else {
                msg = zh
                    ? (L"\u5f53\u524d\u5171 " + std::to_wstring(active_mounts.size()) +
                       L" \u4e2a\u6d3b\u8dc3\u6302\u8f7d\uff08\u53cc\u51fb\u6253\u5f00\u76ee\u5f55\uff09")
                    : (std::to_wstring(active_mounts.size()) +
                       L" active mount(s) (double-click to open folder)");
            }
            SetWindowTextW(stat, msg.c_str());
        }
    }

    void refresh_active_mounts(HWND hwnd) {
        active_mounts = load_active_mounts_live(product_dir);
        populate_active_mounts_listview(hwnd);
    }

    const plyfs::ux::ActiveMountEntry *selected_active_mount(HWND hwnd) const {
        HWND lv = ctrl(hwnd, IDC_LV_MOUNTS);
        if (!lv) return nullptr;
        const int sel = static_cast<int>(SendMessageW(lv, LVM_GETNEXTITEM, static_cast<WPARAM>(-1), MAKELPARAM(LVNI_SELECTED, 0)));
        if (sel < 0 || static_cast<size_t>(sel) >= visible_mounts.size()) return nullptr;
        return &visible_mounts[static_cast<size_t>(sel)];
    }

    void on_mount_copy_path(HWND hwnd) {
        const auto *e = selected_active_mount(hwnd);
        if (!e || e->mount_point.empty()) return;
        const std::wstring mp = utf8_to_wide(e->mount_point);
        if (OpenClipboard(hwnd)) {
            EmptyClipboard();
            const size_t bytes = (mp.size() + 1) * sizeof(wchar_t);
            HGLOBAL hmem = GlobalAlloc(GMEM_MOVEABLE, bytes);
            if (hmem) {
                void *dst = GlobalLock(hmem);
                if (dst) {
                    std::memcpy(dst, mp.c_str(), bytes);
                    GlobalUnlock(hmem);
                    SetClipboardData(CF_UNICODETEXT, hmem);
                } else {
                    GlobalFree(hmem);
                }
            }
            CloseClipboard();
            if (HWND stat = ctrl(hwnd, IDC_LBL_MNT_STAT)) {
                const std::wstring msg = (zh ? L"\u5df2\u590d\u5236\u6302\u8f7d\u70b9\uff1a" : L"Copied mount point: ") + mp;
                SetWindowTextW(stat, msg.c_str());
            }
        }
    }

    void on_mount_open(HWND hwnd) {
        const auto *e = selected_active_mount(hwnd);
        if (!e || e->mount_point.empty()) return;
        const std::wstring mp = utf8_to_wide(e->mount_point);
        ShellExecuteW(hwnd, L"explore", mp.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    }

    void on_mount_unmount_selected(HWND hwnd) {
        const auto *e = selected_active_mount(hwnd);
        if (!e) {
            MessageBoxW(hwnd,
                        zh ? L"\u8bf7\u5148\u9009\u62e9\u4e00\u4e2a\u6d3b\u8dc3\u6302\u8f7d\u3002"
                           : L"Please select an active mount first.",
                        L"PlyFS", MB_OK | MB_ICONINFORMATION);
            return;
        }
        const std::wstring mp = utf8_to_wide(e->mount_point);
        std::string out;
        DWORD rc = 1;
        const bool launched = run_process_capture_utf8(
            product_dir + L"\\plyfs.exe",
            L"unmount " + quote_cli_arg_settings(mp),
            product_dir, 30000, &out, &rc);
        if (!launched || rc != 0) {
            std::wstring msg = zh ? L"\u5378\u8f7d\u5931\u8d25\u3002" : L"Unmount failed.";
            if (!out.empty()) {
                msg += L"\n\n" + utf8_to_wide(out.size() > 500 ? out.substr(0, 500) : out);
            }
            MessageBoxW(hwnd, msg.c_str(), L"PlyFS", MB_OK | MB_ICONWARNING);
        } else {
            plyfs::adjacent::cleanup_tracked_adjacent_mount(mp);
        }
        refresh_active_mounts(hwnd);
    }

    bool on_mount_unmount_all(HWND hwnd, bool skip_confirm) {
        if (active_mounts.empty()) return true;
        if (!skip_confirm) {
            const std::wstring prompt = zh
                ? (L"\u786e\u5b9a\u8981\u4e00\u6b21\u6027\u5378\u8f7d\u5168\u90e8 " +
                   std::to_wstring(active_mounts.size()) + L" \u4e2a\u6d3b\u8dc3\u6302\u8f7d\u5417\uff1f")
                : (L"Unmount all " + std::to_wstring(active_mounts.size()) + L" active mounts now?");
            if (MessageBoxW(hwnd, prompt.c_str(), L"PlyFS", MB_YESNO | MB_ICONQUESTION) != IDYES) {
                return false;
            }
        }
        const auto prev = active_mounts;
        std::string out;
        DWORD rc = 1;
        const bool launched = run_process_capture_utf8(
            product_dir + L"\\plyfs.exe", L"unmount --all", product_dir, 60000, &out, &rc);
        for (const auto &e : prev) {
            const std::wstring mp = utf8_to_wide(e.mount_point);
            if (!mp.empty()) plyfs::adjacent::cleanup_tracked_adjacent_mount(mp);
        }
        refresh_active_mounts(hwnd);
        if (!launched || rc != 0) {
            std::wstring msg = zh ? L"\u6279\u91cf\u5378\u8f7d\u672a\u5b8c\u5168\u6210\u529f\u3002"
                                  : L"Unmount all did not complete cleanly.";
            if (!out.empty()) {
                msg += L"\n\n" + utf8_to_wide(out.size() > 500 ? out.substr(0, 500) : out);
            }
            MessageBoxW(hwnd, msg.c_str(), L"PlyFS", MB_OK | MB_ICONWARNING);
            return false;
        }
        return true;
    }

    void on_mount_quick_mount(HWND hwnd) {
        (void)run_quick_mount_dialog(product_dir, L"", zh);
        refresh_active_mounts(hwnd);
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

HWND add_tab_child(SettingsDialogState *st, int tab_idx, HWND parent,
                   const wchar_t *cls, const wchar_t *text,
                   DWORD style, DWORD ex_style, int x, int y, int w, int h,
                   int id, HFONT font) {
    HWND c = add_child(parent, cls, text, style, ex_style, x, y, w, h, id, font);
    if (c && tab_idx >= 0 && tab_idx < 4) {
        st->tab_ctrls[tab_idx].push_back(c);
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
        st->alive_hwnd = std::make_shared<std::atomic<HWND>>(hwnd);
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

        const int pad = S(12);
        const int tab_w = S(580);
        const int tab_h = S(424);

        // ---- Top-Level Tab Control ----
        HWND htab = add_child(
            hwnd, WC_TABCONTROLW, L"",
            WS_TABSTOP | WS_CLIPSIBLINGS, 0,
            pad, pad, tab_w, tab_h, IDC_TAB_MAIN, st->font);
        (void)populate_settings_tab_headers(htab, zh);

        const int px = pad + S(12);
        const int py = pad + S(34);
        const int gw = tab_w - S(24);

        // ============================================================
        // TAB 0: General & Engine
        // ============================================================
        {
            int y = py;
            const int g1_h = S(186);
            add_tab_child(st, 0, hwnd, L"BUTTON",
                          zh ? L"\u6302\u8f7d\u5f15\u64ce\u4e0e\u9a71\u52a8\u72b6\u6001" : L"Mount Engine && Drivers",
                          BS_GROUPBOX, 0, px, y, gw, g1_h, 0, st->font_bold);
            int iy = y + S(24);
            add_tab_child(st, 0, hwnd, L"STATIC", L"WinFsp:", 0, 0, px + S(14), iy, S(86), S(20), 0, st->font_bold);
            add_tab_child(st, 0, hwnd, L"STATIC", L"", SS_ENDELLIPSIS, 0, px + S(104), iy, S(438), S(20), IDC_LBL_WINFSP_VAL, st->font);
            iy += S(24);
            add_tab_child(st, 0, hwnd, L"STATIC", L"Dokany 2:", 0, 0, px + S(14), iy, S(86), S(20), 0, st->font_bold);
            add_tab_child(st, 0, hwnd, L"STATIC", L"", SS_ENDELLIPSIS, 0, px + S(104), iy, S(438), S(20), IDC_LBL_DOKAN_VAL, st->font);
            iy += S(24);
            add_tab_child(st, 0, hwnd, L"STATIC", L"ProjFS:", 0, 0, px + S(14), iy, S(86), S(20), 0, st->font_bold);
            add_tab_child(st, 0, hwnd, L"STATIC", L"", SS_ENDELLIPSIS, 0, px + S(104), iy, S(438), S(20), IDC_LBL_PROJFS_VAL, st->font);
            iy += S(30);
            add_tab_child(st, 0, hwnd, L"STATIC",
                          zh ? L"\u9ed8\u8ba4\u6302\u8f7d\u5f15\u64ce\uff1a" : L"Default Frontend:",
                          0, 0, px + S(14), iy + S(3), S(116), S(20), 0, st->font);
            HWND cmb_fe = add_tab_child(st, 0, hwnd, L"COMBOBOX", L"",
                                        CBS_DROPDOWNLIST | WS_TABSTOP | WS_VSCROLL, 0,
                                        px + S(134), iy, S(408), S(160), IDC_CMB_FRONTEND, st->font);
            st->frontend_values = {"auto", "winfsp", "smb", "dokan", "projfs"};
            SendMessageW(cmb_fe, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(
                zh ? L"\u81ea\u52a8 \u2014 WinFsp > SMB3 > Dokan > ProjFS\uff08\u63a8\u8350\uff09"
                   : L"Auto - WinFsp > SMB3 > Dokan > ProjFS (Recommended)"));
            SendMessageW(cmb_fe, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(
                zh ? L"WinFsp\uff08\u63a8\u8350\u96f6\u76d8\u5199\u5165\u4e3b\u5f15\u64ce\uff09"
                   : L"WinFsp (Recommended primary zero-write engine)"));
            SendMessageW(cmb_fe, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(
                zh ? L"SMB3 Loopback\uff08\u7eaf MIT \u514d\u9a71\u96f6\u6c34\u5316\u9996\u9009\uff09"
                   : L"SMB3 Loopback (Pure MIT driverless zero-hydration)"));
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
                        const std::string &src_label =
                            (zh && !fe.display_name_zh.empty()) ? fe.display_name_zh
                            : (!fe.display_name.empty() ? fe.display_name : fe.frontend);
                        std::wstring label = utf8_to_wide(src_label);
                        if (label.empty()) label.assign(fe.frontend.begin(), fe.frontend.end());
                        if (fe.display_name.empty() && fe.display_name_zh.empty()) {
                            label += zh ? L"\uff08\u5916\u90e8\u524d\u7aef\u63d2\u4ef6\uff09" : L" (External frontend plugin)";
                        }
                        SendMessageW(cmb_fe, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(label.c_str()));
                    }
                }
            }

            iy += S(38);
            add_tab_child(st, 0, hwnd, L"BUTTON", zh ? L"\u5237\u65b0\u72b6\u6001" : L"Refresh",
                          BS_PUSHBUTTON | WS_TABSTOP, 0, px + S(14), iy, S(96), S(28), IDC_BTN_REFRESH, st->font);
            add_tab_child(st, 0, hwnd, L"BUTTON", zh ? L"\u73af\u5883\u8bca\u65ad (doctor)" : L"Run Doctor",
                          BS_PUSHBUTTON | WS_TABSTOP, 0, px + S(118), iy, S(162), S(28), IDC_BTN_DOCTOR, st->font);
            add_tab_child(st, 0, hwnd, L"BUTTON", zh ? L"\u89e3\u9664 Dokany \u7194\u65ad" : L"Clear Dokan Quarantine",
                          BS_PUSHBUTTON | WS_TABSTOP, 0, px + S(288), iy, S(172), S(28), IDC_BTN_CLEAR_Q, st->font);

            y += g1_h + S(14);
            const int g_rt_h = S(146);
            add_tab_child(st, 0, hwnd, L"BUTTON",
                          zh ? L"\u7cfb\u7edf\u670d\u52a1\u4e0e\u8fd0\u884c\u6001" : L"Services && Runtime Status",
                          BS_GROUPBOX, 0, px, y, gw, g_rt_h, 0, st->font_bold);
            iy = y + S(26);
            add_tab_child(st, 0, hwnd, L"STATIC", zh ? L"PlyFS \u7248\u672c\uff1a" : L"PlyFS Version:",
                          0, 0, px + S(14), iy, S(128), S(20), 0, st->font_bold);
            add_tab_child(st, 0, hwnd, L"STATIC", L"", SS_ENDELLIPSIS, 0, px + S(146), iy, S(396), S(20), IDC_LBL_VER_VAL, st->font);
            iy += S(26);
            add_tab_child(st, 0, hwnd, L"STATIC", zh ? L"PlyFS \u670d\u52a1\uff1a" : L"PlyFS Service:",
                          0, 0, px + S(14), iy, S(128), S(20), 0, st->font_bold);
            add_tab_child(st, 0, hwnd, L"STATIC", L"", SS_ENDELLIPSIS, 0, px + S(146), iy, S(396), S(20), IDC_LBL_SVC_VAL, st->font);
            iy += S(26);
            add_tab_child(st, 0, hwnd, L"STATIC", zh ? L"Broker \u7279\u6743\u670d\u52a1\uff1a" : L"Broker Service:",
                          0, 0, px + S(14), iy, S(128), S(20), 0, st->font_bold);
            add_tab_child(st, 0, hwnd, L"STATIC", L"", SS_ENDELLIPSIS, 0, px + S(146), iy, S(396), S(20), IDC_LBL_BROKER_VAL, st->font);
            iy += S(26);
            add_tab_child(st, 0, hwnd, L"STATIC", zh ? L"\u514d UAC \u81ea\u52a8\u66f4\u65b0\uff1a" : L"Zero-UAC AutoUpdate:",
                          0, 0, px + S(14), iy, S(128), S(20), 0, st->font_bold);
            add_tab_child(st, 0, hwnd, L"STATIC", L"", SS_ENDELLIPSIS, 0, px + S(146), iy, S(396), S(20), IDC_LBL_AUTOUPD_V, st->font);
        }

        // ============================================================
        // TAB 1: Cache & History
        // ============================================================
        {
            int y = py;
            const int g2_h = S(174);
            add_tab_child(st, 1, hwnd, L"BUTTON",
                          zh ? L"\u5185\u5b58\u6863\u4f4d\u4e0e\u7f13\u5b58" : L"Memory && Cache",
                          BS_GROUPBOX, 0, px, y, gw, g2_h, 0, st->font_bold);
            int iy = y + S(26);
            add_tab_child(st, 1, hwnd, L"STATIC", zh ? L"\u5185\u5b58\u6863\u4f4d\uff1a" : L"Memory Profile:",
                          0, 0, px + S(14), iy + S(3), S(130), S(20), 0, st->font);
            HWND cmb_prof = add_tab_child(st, 1, hwnd, L"COMBOBOX", L"",
                                          CBS_DROPDOWNLIST | WS_TABSTOP | WS_VSCROLL, 0,
                                          px + S(150), iy, S(220), S(120), IDC_CMB_PROFILE, st->font);
            SendMessageW(cmb_prof, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(
                zh ? L"\u4f4e\u5360\u7528 (Low)" : L"Low"));
            SendMessageW(cmb_prof, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(
                zh ? L"\u5747\u8861 (Balanced)" : L"Balanced"));
            SendMessageW(cmb_prof, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(
                zh ? L"\u9ad8\u6027\u80fd (Performance)" : L"Performance"));

            iy += S(32);
            add_tab_child(st, 1, hwnd, L"STATIC", zh ? L"\u7a7a\u95f2\u6e05\u7406 TTL (\u79d2)\uff1a" : L"Idle Cleanup TTL (sec):",
                          0, 0, px + S(14), iy + S(3), S(130), S(20), 0, st->font);
            add_tab_child(st, 1, hwnd, L"EDIT", L"", ES_AUTOHSCROLL | ES_NUMBER | WS_TABSTOP, WS_EX_CLIENTEDGE,
                          px + S(150), iy, S(100), S(24), IDC_EDT_TTL, st->font);

            add_tab_child(st, 1, hwnd, L"STATIC", zh ? L"DwarFS \u5757\u7f13\u5b58 (MiB)\uff1a" : L"DwarFS Block Cache (MiB):",
                          0, 0, px + S(270), iy + S(3), S(158), S(20), 0, st->font);
            add_tab_child(st, 1, hwnd, L"EDIT", L"", ES_AUTOHSCROLL | ES_NUMBER | WS_TABSTOP, WS_EX_CLIENTEDGE,
                          px + S(434), iy, S(108), S(24), IDC_EDT_BLOCK_MB, st->font);

            iy += S(34);
            add_tab_child(st, 1, hwnd, L"STATIC", zh ? L"\u78c1\u76d8\u7f13\u5b58\u76ee\u5f55\uff1a" : L"Disk Cache Dir:",
                          0, 0, px + S(14), iy + S(3), S(130), S(20), 0, st->font);
            add_tab_child(st, 1, hwnd, L"EDIT", L"", ES_AUTOHSCROLL | WS_TABSTOP, WS_EX_CLIENTEDGE,
                          px + S(150), iy, S(310), S(24), IDC_EDT_CACHE_DIR, st->font);
            add_tab_child(st, 1, hwnd, L"BUTTON", zh ? L"\u6d4f\u89c8..." : L"Browse...",
                          BS_PUSHBUTTON | WS_TABSTOP, 0, px + S(468), iy, S(74), S(24), IDC_BTN_BROWSE_DIR, st->font);

            iy += S(34);
            add_tab_child(st, 1, hwnd, L"STATIC", zh ? L"\u78c1\u76d8\u7f13\u5b58\u4e0a\u9650 (MiB)\uff1a" : L"Disk Cache Budget (MiB):",
                          0, 0, px + S(14), iy + S(3), S(130), S(20), 0, st->font);
            add_tab_child(st, 1, hwnd, L"EDIT", L"", ES_AUTOHSCROLL | ES_NUMBER | WS_TABSTOP, WS_EX_CLIENTEDGE,
                          px + S(150), iy, S(100), S(24), IDC_EDT_CACHE_MB, st->font);
            add_tab_child(st, 1, hwnd, L"STATIC",
                          zh ? L"\uff08\u7559\u7a7a\u4f7f\u7528\u9ed8\u8ba4\u76ee\u5f55\u4e0e\u9ed8\u8ba4\u9884\u7b97\uff09"
                             : L"(Leave blank for default dir/budget)",
                          0, 0, px + S(262), iy + S(3), S(280), S(20), 0, st->font);

            y += g2_h + S(14);
            const int g4_h = S(186);
            add_tab_child(st, 1, hwnd, L"BUTTON",
                          zh ? L"\u5378\u8f7d\u5386\u53f2\u4e0e\u4e00\u952e\u91cd\u6302"
                             : L"Unmount History && Recovery",
                          BS_GROUPBOX, 0, px, y, gw, g4_h, 0, st->font_bold);
            add_tab_child(st, 1, hwnd, L"LISTBOX", L"",
                          LBS_NOTIFY | WS_VSCROLL | WS_HSCROLL | WS_TABSTOP | LBS_NOINTEGRALHEIGHT,
                          WS_EX_CLIENTEDGE,
                          px + S(14), y + S(24), S(528), S(114), IDC_LST_HISTORY, st->font);
            add_tab_child(st, 1, hwnd, L"STATIC", L"", SS_ENDELLIPSIS, 0,
                          px + S(14), y + S(148), S(204), S(20), IDC_LBL_HIST_STAT, st->font);
            add_tab_child(st, 1, hwnd, L"BUTTON", zh ? L"\u5237\u65b0\u5386\u53f2" : L"Refresh",
                          BS_PUSHBUTTON | WS_TABSTOP, 0,
                          px + S(224), y + S(144), S(86), S(28), IDC_BTN_HIST_REF, st->font);
            add_tab_child(st, 1, hwnd, L"BUTTON", zh ? L"\u4e00\u952e\u91cd\u6302" : L"Remount",
                          BS_PUSHBUTTON | WS_TABSTOP, 0,
                          px + S(318), y + S(144), S(104), S(28), IDC_BTN_HIST_RMNT, st->font);
            add_tab_child(st, 1, hwnd, L"BUTTON", zh ? L"\u514d\u9a71\u52a8\u5bfc\u51fa..." : L"Salvage...",
                          BS_PUSHBUTTON | WS_TABSTOP, 0,
                          px + S(430), y + S(144), S(112), S(28), IDC_BTN_HIST_SLVG, st->font);
        }

        // ============================================================
        // TAB 2: Updates & Security
        // ============================================================
        {
            int y = py;
            const int g_upd_h = S(214);
            add_tab_child(st, 2, hwnd, L"BUTTON",
                          zh ? L"\u8f6f\u4ef6\u66f4\u65b0\uff08Ed25519 \u7b7e\u540d\u6821\u9a8c\uff09"
                             : L"Software Updates (Ed25519 Verified)",
                          BS_GROUPBOX, 0, px, y, gw, g_upd_h, 0, st->font_bold);
            int iy = y + S(24);
            add_tab_child(st, 2, hwnd, L"STATIC", L"", SS_ENDELLIPSIS, 0,
                          px + S(14), iy, S(528), S(20), IDC_LBL_UPD_CUR, st->font_bold);
            iy += S(24);
            add_tab_child(st, 2, hwnd, L"STATIC",
                          zh ? L"\u70b9\u51fb\u201c\u7acb\u5373\u68c0\u67e5\u66f4\u65b0\u201d\u540e\u53f0\u9759\u9ed8\u9a8c\u7b7e\u68c0\u6d4b\uff08\u65e0\u9ed1\u6846\uff09\u3002"
                             : L"Click 'Check Now' to verify updates silently without opening a console.",
                          SS_ENDELLIPSIS, 0,
                          px + S(14), iy, S(528), S(20), IDC_LBL_UPD_STAT, st->font);

            iy += S(30);
            add_tab_child(st, 2, hwnd, L"STATIC", zh ? L"\u66f4\u65b0\u6a21\u5f0f\uff1a" : L"Mode:",
                          0, 0, px + S(14), iy + S(3), S(74), S(20), 0, st->font);
            HWND cmb_um = add_tab_child(st, 2, hwnd, L"COMBOBOX", L"",
                                        CBS_DROPDOWNLIST | WS_TABSTOP | WS_VSCROLL, 0,
                                        px + S(92), iy, S(200), S(120), IDC_CMB_UPD_MODE, st->font);
            SendMessageW(cmb_um, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(
                zh ? L"\u4ec5\u63d0\u9192\uff08\u9ed8\u8ba4\uff09" : L"Notify only (Default)"));
            SendMessageW(cmb_um, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(
                zh ? L"\u81ea\u52a8\u9759\u9ed8\u66f4\u65b0\uff08\u65e0 UAC\uff09" : L"Auto silent update"));
            SendMessageW(cmb_um, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(
                zh ? L"\u5173\u95ed" : L"Off"));

            add_tab_child(st, 2, hwnd, L"STATIC", zh ? L"\u9891\u9053\uff1a" : L"Channel:",
                          0, 0, px + S(316), iy + S(3), S(56), S(20), 0, st->font);
            HWND cmb_uc = add_tab_child(st, 2, hwnd, L"COMBOBOX", L"",
                                        CBS_DROPDOWNLIST | WS_TABSTOP | WS_VSCROLL, 0,
                                        px + S(376), iy, S(166), S(100), IDC_CMB_UPD_CHAN, st->font);
            SendMessageW(cmb_uc, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"stable"));
            SendMessageW(cmb_uc, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"beta"));

            iy += S(34);
            add_tab_child(st, 2, hwnd, L"STATIC", zh ? L"\u68c0\u67e5\u95f4\u9694 (\u5c0f\u65f6)\uff1a" : L"Check Interval (h):",
                          0, 0, px + S(14), iy + S(3), S(116), S(20), 0, st->font);
            add_tab_child(st, 2, hwnd, L"EDIT", L"", ES_AUTOHSCROLL | ES_NUMBER | WS_TABSTOP, WS_EX_CLIENTEDGE,
                          px + S(134), iy, S(72), S(24), IDC_EDT_UPD_HOURS, st->font);
            add_tab_child(st, 2, hwnd, L"BUTTON",
                          zh ? L"\u5141\u8bb8\u81ea\u52a8\u66f4\u65b0\u5185\u6838\u9a71\u52a8\uff08\u9700\u91cd\u542f\u65f6\u5c06\u5ef6\u8fdf\uff09"
                             : L"Allow automatic kernel driver updates",
                          BS_AUTOCHECKBOX | WS_TABSTOP, 0,
                          px + S(224), iy + S(1), S(318), S(22), IDC_CHK_UPD_DRV, st->font);

            iy += S(40);
            add_tab_child(st, 2, hwnd, L"BUTTON", zh ? L"\u7acb\u5373\u68c0\u67e5\u66f4\u65b0" : L"Check Now",
                          BS_PUSHBUTTON | WS_TABSTOP, 0,
                          px + S(14), iy, S(132), S(30), IDC_BTN_CHECK_UPD, st->font);
            HWND btn_apply_upd = add_tab_child(st, 2, hwnd, L"BUTTON",
                                               zh ? L"\u7acb\u5373\u4e0b\u8f7d\u5e76\u66f4\u65b0" : L"Download && Install",
                                               BS_PUSHBUTTON | WS_TABSTOP, 0,
                                               px + S(156), iy, S(162), S(30), IDC_BTN_APPLY_UPD, st->font);
            if (btn_apply_upd) {
                EnableWindow(btn_apply_upd, FALSE);
                if (!st->elevated) SendMessageW(btn_apply_upd, BCM_SETSHIELD, 0, TRUE);
            }
            HWND btn_rel = add_tab_child(st, 2, hwnd, L"BUTTON",
                                         zh ? L"\u67e5\u770b\u53d1\u5e03\u8bf4\u660e" : L"Release Notes",
                                         BS_PUSHBUTTON | WS_TABSTOP, 0,
                                         px + S(328), iy, S(124), S(30), IDC_BTN_REL_NOTES, st->font);
            if (btn_rel) EnableWindow(btn_rel, FALSE);

            y += g_upd_h + S(16);
            const int g3_h = S(104);
            add_tab_child(st, 2, hwnd, L"BUTTON",
                          zh ? L"\u670d\u52a1\u5b89\u5168\u7b56\u7565\uff08\u4ec5\u7cfb\u7edf\u7ea7\u914d\u7f6e\u751f\u6548\uff09"
                             : L"Service Security Policy (System Config Only)",
                          BS_GROUPBOX, 0, px, y, gw, g3_h, 0, st->font_bold);
            add_tab_child(st, 2, hwnd, L"BUTTON",
                          zh ? L"\u5141\u8bb8\u670d\u52a1\u52a0\u8f7d\u7ba1\u7406\u5458\u53d7\u63a7\u76ee\u5f55\u4e0b\u7684\u672a\u7b7e\u540d\u81ea\u7f16\u8bd1\u9a71\u52a8 DLL"
                             : L"Allow service to load unsigned self-built driver DLLs in admin directories",
                          BS_AUTOCHECKBOX | WS_TABSTOP, 0,
                          px + S(14), y + S(28), S(528), S(22), IDC_CHK_UNSIGNED, st->font);
            add_tab_child(st, 2, hwnd, L"STATIC",
                          zh ? L"\u9ed8\u8ba4\u5173\u95ed\uff08\u5f3a\u5236\u79bb\u7ebf Authenticode \u7b7e\u540d\u6821\u9a8c\uff09\u3002\u4ec5\u901a\u8fc7\u4e0b\u65b9\u201c\u5e94\u7528\u5230\u7cfb\u7edf\u914d\u7f6e\u201d\u5199\u5165\u751f\u6548\u3002"
                             : L"Disabled by default (enforces offline Authenticode verification). Applies only via 'Apply to System'.",
                          0, 0, px + S(14), y + S(58), S(528), S(32), 0, st->font);
        }

        // ============================================================
        // TAB 3: Active Mounts (also reused in Uninstall Check mode)
        // ============================================================
        {
            int y = py;
            int list_h = S(302);
            if (st->uninstall_mode) {
                add_tab_child(st, 3, hwnd, L"STATIC",
                              zh ? L"\u5378\u8f7d PlyFS \u524d\u68c0\u6d4b\u5230\u6d3b\u8dc3\u6302\u8f7d\u3002\u5efa\u8bae\u5148\u5168\u90e8\u5378\u8f7d\uff0c\u907f\u514d\u76ee\u5f55\u6b8b\u7559\u5360\u4f4d\u6216\u88ab\u5360\u7528\u3002"
                                 : L"Active PlyFS mounts detected before uninstalling. Unmount all first to avoid locked or stale folders.",
                              0, 0, px, y, gw, S(34), IDC_LBL_UNINST_BANNER, st->font_bold);
                y += S(38);
                list_h = S(264);
            } else {
                add_tab_child(st, 3, hwnd, L"STATIC",
                              zh ? L"\u7b5b\u9009\uff1a" : L"Filter:",
                              0, 0, px, y + S(3), S(48), S(20), 0, st->font);
                HWND cmb_f = add_tab_child(st, 3, hwnd, L"COMBOBOX", L"",
                                           CBS_DROPDOWNLIST | WS_TABSTOP | WS_VSCROLL, 0,
                                           px + S(52), y, S(148), S(120), IDC_CMB_MNT_FILTER, st->font);
                if (cmb_f) {
                    SendMessageW(cmb_f, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(zh ? L"\u5168\u90e8\u6302\u8f7d" : L"All Mounts"));
                    SendMessageW(cmb_f, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(zh ? L"\u4ec5\u4e34\u65f6" : L"Temporary Only"));
                    SendMessageW(cmb_f, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(zh ? L"\u4ec5\u56fa\u5b9a (Pinned)" : L"Pinned Only"));
                    SendMessageW(cmb_f, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(zh ? L"\u4ec5\u8fdc\u7a0b URL" : L"Remote URLs"));
                    SendMessageW(cmb_f, CB_SETCURSEL, 0, 0);
                }
                y += S(30);
                list_h = S(272);
            }
            HWND lv = add_tab_child(st, 3, hwnd, WC_LISTVIEWW, L"",
                                    LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | WS_TABSTOP,
                                    WS_EX_CLIENTEDGE,
                                    px, y, gw, list_h, IDC_LV_MOUNTS, st->font);
            if (lv) {
                SendMessageW(lv, LVM_SETEXTENDEDLISTVIEWSTYLE, 0, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);
                auto add_col = [&](int idx, const wchar_t *title, int width) {
                    LVCOLUMNW col{};
                    col.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;
                    col.pszText = const_cast<LPWSTR>(title);
                    col.cx = width;
                    col.iSubItem = idx;
                    SendMessageW(lv, LVM_INSERTCOLUMNW, static_cast<WPARAM>(idx), reinterpret_cast<LPARAM>(&col));
                };
                add_col(0, zh ? L"\u6302\u8f7d\u70b9" : L"Mount Point", S(186));
                add_col(1, zh ? L"\u6765\u6e90" : L"Source", S(220));
                add_col(2, zh ? L"\u7c7b\u578b" : L"Type", S(66));
                add_col(3, L"ID", S(68));
            }
            y += list_h + S(8);
            add_tab_child(st, 3, hwnd, L"STATIC", L"", SS_ENDELLIPSIS, 0,
                          px, y, gw, S(20), IDC_LBL_MNT_STAT, st->font);
            y += S(26);
            add_tab_child(st, 3, hwnd, L"BUTTON", zh ? L"\u5237\u65b0" : L"Refresh",
                          BS_PUSHBUTTON | WS_TABSTOP, 0, px, y, S(62), S(28), IDC_BTN_MNT_REF, st->font);
            add_tab_child(st, 3, hwnd, L"BUTTON", zh ? L"\u6253\u5f00" : L"Open",
                          BS_PUSHBUTTON | WS_TABSTOP, 0, px + S(70), y, S(64), S(28), IDC_BTN_MNT_OPEN, st->font);
            add_tab_child(st, 3, hwnd, L"BUTTON", zh ? L"\u590d\u5236\u8def\u5f84" : L"Copy Path",
                          BS_PUSHBUTTON | WS_TABSTOP, 0, px + S(142), y, S(82), S(28), IDC_BTN_MNT_COPY, st->font);
            add_tab_child(st, 3, hwnd, L"BUTTON", zh ? L"\u5378\u8f7d\u9009\u4e2d" : L"Unmount",
                          BS_PUSHBUTTON | WS_TABSTOP, 0, px + S(232), y, S(102), S(28), IDC_BTN_MNT_UMNT, st->font);
            add_tab_child(st, 3, hwnd, L"BUTTON", zh ? L"\u5168\u90e8\u5378\u8f7d" : L"Unmount All",
                          BS_PUSHBUTTON | WS_TABSTOP, 0, px + S(342), y, S(88), S(28), IDC_BTN_MNT_UMNT_ALL, st->font);
            if (!st->uninstall_mode) {
                add_tab_child(st, 3, hwnd, L"BUTTON", zh ? L"\u5feb\u901f\u6302\u8f7d..." : L"Quick Mount...",
                              BS_PUSHBUTTON | WS_TABSTOP, 0, px + S(438), y, S(104), S(28), IDC_BTN_MNT_QUICK, st->font);
            }
        }

        // Keep tab control behind page children in Z-order
        SetWindowPos(htab, HWND_BOTTOM, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);

        // ---- Bottom Action Bar (shared across all tabs, or adapted in Uninstall Mode) ----
        const int by = pad + tab_h + S(12);
        if (st->uninstall_mode) {
            add_child(hwnd, L"BUTTON",
                      zh ? L"\u5168\u90e8\u5378\u8f7d\u5e76\u7ee7\u7eed\u5378\u8f7d\u8f6f\u4ef6"
                         : L"Unmount All && Continue Uninstall",
                      BS_DEFPUSHBUTTON | WS_TABSTOP, 0, pad, by, S(248), S(30), IDC_BTN_UNINST_UMNT_CONT, st->font);
            add_child(hwnd, L"BUTTON",
                      zh ? L"\u7ee7\u7eed\u5378\u8f7d" : L"Continue Uninstall",
                      BS_PUSHBUTTON | WS_TABSTOP, 0, pad + S(258), by, S(156), S(30), IDC_BTN_UNINST_CONT, st->font);
            add_child(hwnd, L"BUTTON",
                      zh ? L"\u53d6\u6d88\u5378\u8f7d" : L"Cancel Uninstall",
                      BS_PUSHBUTTON | WS_TABSTOP, 0, pad + S(424), by, S(156), S(30), IDC_BTN_UNINST_CANCEL, st->font);
        } else {
            add_child(hwnd, L"BUTTON", zh ? L"\u6062\u590d\u9ed8\u8ba4" : L"Reset",
                      BS_PUSHBUTTON | WS_TABSTOP, 0, pad, by, S(84), S(30), IDC_BTN_RESET, st->font);
            add_child(hwnd, L"BUTTON", zh ? L"\u6253\u5f00\u914d\u7f6e\u76ee\u5f55" : L"Config Folder",
                      BS_PUSHBUTTON | WS_TABSTOP, 0, pad + S(92), by, S(106), S(30), IDC_BTN_OPEN_DIR, st->font);
            add_child(hwnd, L"BUTTON", zh ? L"\u4fdd\u5b58\u7528\u6237\u914d\u7f6e" : L"Save User",
                      BS_DEFPUSHBUTTON | WS_TABSTOP, 0, pad + S(234), by, S(112), S(30), IDC_BTN_SAVE_USER, st->font);
            HWND btn_sys = add_child(hwnd, L"BUTTON",
                                     zh ? L"\u5e94\u7528\u5230\u7cfb\u7edf\u914d\u7f6e" : L"Apply to System",
                                     BS_PUSHBUTTON | WS_TABSTOP, 0,
                                     pad + S(354), by, S(148), S(30), IDC_BTN_SAVE_SYS, st->font);
            if (!st->elevated && btn_sys) {
                SendMessageW(btn_sys, BCM_SETSHIELD, 0, TRUE);
            }
            add_child(hwnd, L"BUTTON", zh ? L"\u5173\u95ed" : L"Close",
                      BS_PUSHBUTTON | WS_TABSTOP, 0, pad + S(510), by, S(70), S(30), IDC_BTN_CLOSE, st->font);
        }

        // Load configs, populate, and select initial tab
        st->system_cfg = plyfs::config::load_effective_config(true).config;
        st->working_cfg = plyfs::config::load_effective_config(false).config;
        st->working_cfg.allow_unsigned_driver_dll = st->system_cfg.allow_unsigned_driver_dll;
        st->populate_controls_from_cfg(hwnd, st->working_cfg);
        st->refresh_driver_and_runtime_labels(hwnd);
        st->refresh_unmount_history(hwnd);
        st->refresh_active_mounts(hwnd);
        const int start_tab = std::clamp(st->initial_tab, 0, 3);
        TabCtrl_SetCurSel(htab, start_tab);
        st->switch_tab(start_tab);
        return 0;
    }
    case WM_NOTIFY: {
        if (!st) break;
        auto *nm = reinterpret_cast<NMHDR *>(lp);
        if (nm && nm->idFrom == IDC_TAB_MAIN && nm->code == TCN_SELCHANGE) {
            const int sel = TabCtrl_GetCurSel(nm->hwndFrom);
            st->switch_tab(sel);
            if (sel == 3) st->refresh_active_mounts(hwnd);
            return 0;
        }
        if (nm && nm->idFrom == IDC_LV_MOUNTS && nm->code == NM_DBLCLK) {
            st->on_mount_open(hwnd);
            return 0;
        }
        if (nm && nm->idFrom == IDC_LV_MOUNTS && nm->code == LVN_ITEMCHANGED) {
            st->sync_mount_selection_buttons(hwnd);
            return 0;
        }
        break;
    }
    case WM_APP_UPDATE_CHECK_DONE:
        if (st) st->on_update_check_done(hwnd, reinterpret_cast<UpdateCheckResult *>(lp));
        return 0;
    case WM_APP_UPDATE_APPLY_DONE:
        if (st) st->on_update_apply_done(hwnd, reinterpret_cast<AsyncUpdateApplyPayload *>(lp));
        return 0;
    case WM_APP_DOCTOR_DONE:
        if (st) st->on_doctor_done(hwnd, reinterpret_cast<AsyncDoctorPayload *>(lp));
        return 0;
    case WM_COMMAND: {
        if (!st) break;
        const int id = LOWORD(wp);
        const int code = HIWORD(wp);
        if (id == IDC_CMB_PROFILE && code == CBN_SELCHANGE) {
            st->on_profile_changed(hwnd);
            return 0;
        }
        if (id == IDC_CMB_MNT_FILTER && code == CBN_SELCHANGE) {
            st->populate_active_mounts_listview(hwnd);
            return 0;
        }
        if (code != BN_CLICKED) break;
        switch (id) {
        case IDC_BTN_REFRESH:
            st->refresh_driver_and_runtime_labels(hwnd);
            return 0;
        case IDC_BTN_DOCTOR:
            st->on_run_doctor(hwnd);
            return 0;
        case IDC_BTN_CHECK_UPD:
            st->on_check_update(hwnd);
            return 0;
        case IDC_BTN_APPLY_UPD:
            st->on_apply_update(hwnd);
            return 0;
        case IDC_BTN_REL_NOTES:
            st->on_open_release_notes(hwnd);
            return 0;
        case IDC_BTN_CLEAR_Q:
            clear_user_dokan_quarantine();
            st->refresh_driver_and_runtime_labels(hwnd);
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
        case IDC_BTN_MNT_REF:
            st->refresh_active_mounts(hwnd);
            return 0;
        case IDC_BTN_MNT_OPEN:
            st->on_mount_open(hwnd);
            return 0;
        case IDC_BTN_MNT_COPY:
            st->on_mount_copy_path(hwnd);
            return 0;
        case IDC_BTN_MNT_UMNT:
            st->on_mount_unmount_selected(hwnd);
            return 0;
        case IDC_BTN_MNT_UMNT_ALL:
            st->on_mount_unmount_all(hwnd, false);
            return 0;
        case IDC_BTN_MNT_QUICK:
            st->on_mount_quick_mount(hwnd);
            return 0;
        case IDC_BTN_UNINST_UMNT_CONT:
            if (st->on_mount_unmount_all(hwnd, true) || st->active_mounts.empty()) {
                st->dialog_exit_code = 0;
                DestroyWindow(hwnd);
            }
            return 0;
        case IDC_BTN_UNINST_CONT:
            st->dialog_exit_code = 0;
            DestroyWindow(hwnd);
            return 0;
        case IDC_BTN_UNINST_CANCEL:
            st->dialog_exit_code = 2;
            DestroyWindow(hwnd);
            return 0;
        case IDC_BTN_CLOSE:
        case IDCANCEL:
            if (st->uninstall_mode) st->dialog_exit_code = 2;
            DestroyWindow(hwnd);
            return 0;
        default:
            break;
        }
        break;
    }
    case WM_CLOSE:
        if (st && st->uninstall_mode) st->dialog_exit_code = 2;
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        if (st) {
            if (st->alive_hwnd) st->alive_hwnd->store(nullptr);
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
    const size_t slash = clean.find_last_of(L"\\");
    if (slash == std::wstring::npos || slash + 1 >= clean.size()) {
        return {};
    }
    const std::wstring parent = clean.substr(0, slash);
    std::wstring name = clean.substr(slash + 1);
    if (name.empty() || name == L"." || name == L"..") return {};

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

    const std::wstring prefix = parent + L"\\";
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

SettingsRuntimeSummary probe_settings_runtime_summary(const std::wstring &product_dir) {
    SettingsRuntimeSummary out{};
    if (!product_dir.empty()) {
        WORD maj = 0, min = 0, bld = 0, rev = 0;
        if (read_file_version4(product_dir + L"\\plyfs.exe", &maj, &min, &bld, &rev)) {
            out.plyfs_version = std::to_wstring(maj) + L"." +
                                std::to_wstring(min) + L"." +
                                std::to_wstring(bld);
        }
    }
    if (out.plyfs_version.empty()) {
#ifdef PLYFS_VERSION_STRING
        out.plyfs_version = utf8_to_wide(PLYFS_VERSION_STRING);
#endif
    }

    query_service_basic_state(L"PlyFS", &out.plyfs_svc_installed, &out.plyfs_svc_running);
    query_service_basic_state(L"PlyfsBrokerSvc", &out.broker_svc_installed, &out.broker_svc_running);

    // Check install-meta.json (parent of bin/) for elevated_updater_registered,
    // or fallback to Task Scheduler XML file presence (read-only, zero console).
    if (!product_dir.empty()) {
        std::filesystem::path meta_path = std::filesystem::path(product_dir).parent_path() / L"install-meta.json";
        std::ifstream ifs(meta_path, std::ios::binary);
        if (ifs) {
            std::ostringstream oss;
            oss << ifs.rdbuf();
            bool reg = false;
            if (json_extract_bool_field(oss.str(), "elevated_updater_registered", &reg) && reg) {
                out.autoupdate_task_registered = true;
            }
        }
    }
    if (!out.autoupdate_task_registered) {
        wchar_t sys[MAX_PATH + 1]{};
        const UINT n = GetSystemDirectoryW(sys, MAX_PATH);
        if (n > 0 && n < MAX_PATH) {
            const std::wstring task_file = std::wstring(sys, n) + L"\\Tasks\\PlyFS-AutoUpdate";
            if (GetFileAttributesW(task_file.c_str()) != INVALID_FILE_ATTRIBUTES) {
                out.autoupdate_task_registered = true;
            }
        }
    }
    return out;
}

bool parse_update_check_json(const std::string &json_output, UpdateCheckResult *out) {
    if (!out) return false;
    *out = {};

    // Locate the last JSON object block in case stderr emitted a warning line first.
    const size_t open = json_output.rfind('{');
    const size_t close = json_output.rfind('}');
    if (open == std::string::npos || close == std::string::npos || close <= open) {
        return false;
    }
    const std::string obj = json_output.substr(open, close - open + 1);
    bool ok_val = false;
    if (!json_extract_bool_field(obj, "ok", &ok_val)) {
        return false;
    }
    out->ok = ok_val;
    json_extract_string_field(obj, "decision", &out->decision);
    json_extract_string_field(obj, "current_version", &out->current_version);
    json_extract_string_field(obj, "latest_version", &out->latest_version);
    json_extract_string_field(obj, "verified_key_id", &out->verified_key_id);
    json_extract_bool_field(obj, "requires_driver_upgrade", &out->requires_driver_upgrade);
    json_extract_string_field(obj, "release_notes_url", &out->release_notes_url);
    json_extract_string_field(obj, "reason", &out->reason);
    if (out->decision.empty() && !ok_val) {
        std::string msg, err_code;
        json_extract_string_field(obj, "message", &msg);
        json_extract_string_field(obj, "error", &err_code);
        if (!msg.empty() || !err_code.empty()) {
            out->decision = "error";
            if (out->reason.empty()) {
                out->reason = !msg.empty() ? msg : err_code;
            }
            return true;
        }
    }
    return !out->decision.empty();
}

bool populate_settings_tab_headers(HWND htab, bool zh) {
    if (!htab) return false;
    std::wstring titles[4] = {
        zh ? L"\u5e38\u89c4\u4e0e\u5f15\u64ce" : L"General && Engine",
        zh ? L"\u7f13\u5b58\u4e0e\u5386\u53f2" : L"Cache && History",
        zh ? L"\u66f4\u65b0\u4e0e\u5b89\u5168" : L"Updates && Security",
        zh ? L"\u6d3b\u8dc3\u6302\u8f7d" : L"Active Mounts",
    };
    bool all_ok = true;
    for (int i = 0; i < 4; ++i) {
        TCITEMW tie{};
        tie.mask = TCIF_TEXT;
        tie.pszText = titles[i].data();
        if (SendMessageW(htab, TCM_INSERTITEMW, static_cast<WPARAM>(i),
                         reinterpret_cast<LPARAM>(&tie)) == -1) {
            all_ok = false;
        }
    }
    return all_ok;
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

namespace {
int run_settings_dialog_impl(const std::wstring &product_dir,
                             bool zh,
                             int initial_tab,
                             bool uninstall_mode) {
    if (HWND con = GetConsoleWindow()) {
        ShowWindow(con, SW_HIDE);
    }

    HRESULT com_hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    INITCOMMONCONTROLSEX icc{
        sizeof(icc),
        ICC_STANDARD_CLASSES | ICC_WIN95_CLASSES | ICC_TAB_CLASSES | ICC_LISTVIEW_CLASSES};
    InitCommonControlsEx(&icc);

    SettingsDialogState st{};
    st.product_dir = product_dir;
    st.zh = zh;
    st.initial_tab = std::clamp(initial_tab, 0, 3);
    st.uninstall_mode = uninstall_mode;
    st.dialog_exit_code = uninstall_mode ? 2 : 0;
    st.elevated = is_process_elevated();
    HDC hdc = GetDC(nullptr);
    if (hdc) {
        st.dpi = GetDeviceCaps(hdc, LOGPIXELSX);
        ReleaseDC(nullptr, hdc);
    }
    if (st.dpi < 96) st.dpi = 96;

    const wchar_t *kClassName = L"PlyFSSettingsDialogClassV2";
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = settings_wnd_proc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.hIcon = LoadIconW(wc.hInstance, MAKEINTRESOURCEW(1));
    wc.hIconSm = static_cast<HICON>(LoadImageW(wc.hInstance, MAKEINTRESOURCEW(1), IMAGE_ICON,
                                               GetSystemMetrics(SM_CXSMICON),
                                               GetSystemMetrics(SM_CYSMICON), LR_DEFAULTCOLOR));
    wc.hCursor = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512));
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
    wc.lpszClassName = kClassName;
    RegisterClassExW(&wc);

    const DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
    RECT rc{0, 0, st.S(604), st.S(490)};
    AdjustWindowRectEx(&rc, style, FALSE, 0);
    const int win_w = rc.right - rc.left;
    const int win_h = rc.bottom - rc.top;
    const int scr_w = GetSystemMetrics(SM_CXSCREEN);
    const int scr_h = GetSystemMetrics(SM_CYSCREEN);
    const int pos_x = std::max(0, (scr_w - win_w) / 2);
    const int pos_y = std::max(0, (scr_h - win_h) / 2);

    const wchar_t *title = uninstall_mode
        ? (zh ? L"PlyFS \u5378\u8f7d\u524d\u68c0\u67e5 \u2014 \u6d3b\u8dc3\u6302\u8f7d"
              : L"PlyFS Uninstall Check - Active Mounts")
        : (zh ? L"PlyFS \u8bbe\u7f6e" : L"PlyFS Settings");

    HWND hwnd = CreateWindowExW(
        WS_EX_CONTROLPARENT,
        kClassName,
        title,
        style,
        pos_x, pos_y, win_w, win_h,
        nullptr, nullptr, GetModuleHandleW(nullptr), &st);
    if (!hwnd) {
        if (SUCCEEDED(com_hr)) CoUninitialize();
        return uninstall_mode ? 0 : 1;
    }

    ShowWindow(hwnd, SW_SHOWNORMAL);
    UpdateWindow(hwnd);

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (msg.message == WM_KEYDOWN && msg.wParam == VK_ESCAPE) {
            if (st.uninstall_mode) st.dialog_exit_code = 2;
            DestroyWindow(hwnd);
            continue;
        }
        if (!IsDialogMessageW(hwnd, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    if (SUCCEEDED(com_hr)) CoUninitialize();
    return st.dialog_exit_code;
}
} // namespace

int run_settings_dialog(const std::wstring &product_dir, bool zh, int initial_tab) {
    return run_settings_dialog_impl(product_dir, zh, initial_tab, false);
}

int run_active_mounts_uninstall_dialog(const std::wstring &product_dir, bool zh) {
    const auto active = load_active_mounts_live(product_dir);
    if (active.empty()) return 0;
    return run_settings_dialog_impl(product_dir, zh, 3, true);
}

} // namespace fastfs::shell
