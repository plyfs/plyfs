/**
 * @file cowgit_engine_win.cpp
 *
 * Windows CowGit engine backed by WinFsp (primary) and Dokany 2 (secondary)
 * via PlyFS `vfsbridge` + `unionfs_shared` (`OverlayFs` + `overlay_filters`).
 *
 * Pure MIT. Loads `dokany-frontend.dll`, `winfsp-frontend.dll`, and
 * `git-backend.dll` dynamically at runtime via `PluginLoader`.
 * Intentionally never falls back to ProjFS for writable CowGit mounts.
 */

#include "cowgit_engine.h"
#include "cowgit_index_seed_win.h"
#include "cowgit_fsmonitor_win.h"

#include "runtime/manifest/plugin_manifest.h"
#include "runtime/plugin/plugin_loader.h"
#include "runtime/security/dokany_crash_guard.h"
#include "runtime/security/volume_mount_reparse.h"
#include "runtime/worker/service_owned_frontend_policy.h"
#include "vfsbridge/vfsbridge.h"

#include <windows.h>
#include <restartmanager.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <memory>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace cowgit {

namespace {

std::wstring utf8_to_wide(const std::string &s) {
    if (s.empty()) return {};
    int need = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (need <= 0) return {};
    std::wstring out(static_cast<size_t>(need), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), &out[0], need);
    return out;
}

std::string wide_to_utf8(const std::wstring &w) {
    if (w.empty()) return {};
    int need = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()),
                                   nullptr, 0, nullptr, nullptr);
    if (need <= 0) return {};
    std::string out(static_cast<size_t>(need), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()),
                        &out[0], need, nullptr, nullptr);
    return out;
}

std::wstring to_win_path(const std::string &p) {
    std::wstring w = utf8_to_wide(p);
    for (wchar_t &c : w) {
        if (c == L'/') c = L'\\';
    }
    while (w.size() > 3 && w.back() == L'\\') w.pop_back();
    return w;
}

std::wstring quote_win_arg(const std::wstring &arg) {
    if (!arg.empty() && arg.find_first_of(L" \t\n\v\"") == std::wstring::npos) {
        return arg;
    }
    std::wstring out = L"\"";
    for (size_t i = 0; i < arg.size(); ++i) {
        size_t bs = 0;
        while (i < arg.size() && arg[i] == L'\\') {
            ++bs;
            ++i;
        }
        if (i == arg.size()) {
            out.append(bs * 2, L'\\');
            break;
        }
        if (arg[i] == L'"') {
            out.append(bs * 2 + 1, L'\\');
            out.push_back(L'"');
        } else {
            out.append(bs, L'\\');
            out.push_back(arg[i]);
        }
    }
    out.push_back(L'"');
    return out;
}

std::wstring self_exe_path() {
    std::wstring buf(1024, L'\0');
    for (;;) {
        DWORD n = GetModuleFileNameW(nullptr, &buf[0], static_cast<DWORD>(buf.size()));
        if (n == 0) return {};
        if (n < buf.size() - 1) {
            buf.resize(n);
            return buf;
        }
        buf.resize(buf.size() * 2);
    }
}

bool file_exists_w(const std::wstring &p) {
    DWORD a = GetFileAttributesW(p.c_str());
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

thread_local std::string g_last_mount_warning;

std::string to_lower_ascii_str(std::string s) {
    for (char &c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

bool load_cowgit_plugin_manifest(fastfs::manifest::PluginManifest *out,
                                 std::string *err_out = nullptr) {
    const std::wstring plugin_dir = fastfs::runtime::PluginLoader::executable_plugin_directory();
    if (plugin_dir.empty()) {
        if (err_out) *err_out = "unable to locate PlyFS plugins directory";
        return false;
    }
    return fastfs::manifest::load_plugin_manifest(plugin_dir, out, err_out);
}

std::vector<fastfs::manifest::ManifestPluginEntry> discover_available_external_frontends(
    const fastfs::manifest::PluginManifest &manifest) {
    std::vector<fastfs::manifest::ManifestPluginEntry> out;
    const std::wstring plugin_dir = fastfs::runtime::PluginLoader::executable_plugin_directory();
    if (plugin_dir.empty()) return out;
    for (const auto &entry : fastfs::manifest::list_external_frontends(manifest)) {
        if (file_exists_w(plugin_dir + L"\\" + entry.plugin_dll)) {
            out.push_back(entry);
        }
    }
    return out;
}

bool find_external_frontend_entry(const std::string &name_lower,
                                  fastfs::manifest::ManifestPluginEntry *out,
                                  std::string *manifest_err_out = nullptr) {
    fastfs::manifest::PluginManifest manifest;
    if (!load_cowgit_plugin_manifest(&manifest, manifest_err_out)) {
        return false;
    }
    for (const auto &entry : discover_available_external_frontends(manifest)) {
        if (entry.frontend == name_lower) {
            if (out) *out = entry;
            return true;
        }
    }
    return false;
}

std::string configured_preferred_windows_frontend() {
    const std::string ext = fastfs::worker::resolve_configured_external_frontend_name();
    if (!ext.empty()) return ext;
    const uint32_t id = fastfs::worker::resolve_configured_default_frontend_id(true);
    if (id == FASTFS_FRONTEND_WINFSP) return "winfsp";
    if (id == FASTFS_FRONTEND_DOKAN) return "dokan";
    // ProjFS is intentionally never used for writable CowGit mounts.
    return {};
}

bool is_dokany_runtime_available() {
    const std::wstring plugin_dir = fastfs::runtime::PluginLoader::executable_plugin_directory();
    if (plugin_dir.empty() || !file_exists_w(plugin_dir + L"\\dokany-frontend.dll")) {
        return false;
    }
    fastfs::manifest::PluginManifest manifest;
    if (!load_cowgit_plugin_manifest(&manifest)) {
        return false;
    }
    const auto *entry = fastfs::manifest::find_plugin(manifest, L"dokany-frontend.dll");
    if (!entry || !fastfs::manifest::is_license_allowed_for_package(entry->license)) {
        return false;
    }
    return fastfs::security::probe_dokany_runtime().ready();
}

bool is_winfsp_runtime_available() {
    const std::wstring plugin_dir = fastfs::runtime::PluginLoader::executable_plugin_directory();
    if (plugin_dir.empty() || !file_exists_w(plugin_dir + L"\\winfsp-frontend.dll")) {
        return false;
    }
    fastfs::manifest::PluginManifest manifest;
    if (!load_cowgit_plugin_manifest(&manifest)) {
        return false;
    }
    const auto *entry = fastfs::manifest::find_plugin(manifest, L"winfsp-frontend.dll");
    if (!entry || !fastfs::manifest::is_license_allowed_for_package(entry->license)) {
        return false;
    }
    HMODULE h = LoadLibraryW(L"winfsp-x64.dll");
    if (h) {
        FreeLibrary(h);
        return true;
    }
    // WinFsp is typically installed under Program Files (x86)\WinFsp\bin
    wchar_t pf86[MAX_PATH]{};
    if (GetEnvironmentVariableW(L"ProgramFiles(x86)", pf86, MAX_PATH) > 0) {
        if (file_exists_w(std::wstring(pf86) + L"\\WinFsp\\bin\\winfsp-x64.dll")) {
            return true;
        }
    }
    wchar_t pf[MAX_PATH]{};
    if (GetEnvironmentVariableW(L"ProgramFiles", pf, MAX_PATH) > 0) {
        if (file_exists_w(std::wstring(pf) + L"\\WinFsp\\bin\\winfsp-x64.dll")) {
            return true;
        }
    }
    return false;
}

uint64_t get_process_creation_ticks(HANDLE h) {
    if (!h) return 0;
    FILETIME ct{}, et{}, kt{}, ut{};
    if (!GetProcessTimes(h, &ct, &et, &kt, &ut)) return 0;
    return (static_cast<uint64_t>(ct.dwHighDateTime) << 32) | static_cast<uint64_t>(ct.dwLowDateTime);
}

bool is_cowgit_process_handle(HANDLE h) {
    wchar_t buf[32768];
    DWORD sz = static_cast<DWORD>(sizeof(buf) / sizeof(buf[0]));
    if (!QueryFullProcessImageNameW(h, 0, buf, &sz) || sz == 0) return false;
    std::wstring path(buf, sz);
    const std::size_t slash = path.find_last_of(L"\\/");
    std::wstring base = (slash == std::wstring::npos) ? path : path.substr(slash + 1);
    for (wchar_t &c : base) {
        if (c >= L'A' && c <= L'Z') c = static_cast<wchar_t>(c - L'A' + L'a');
    }
    return base == L"cowgit.exe" || base == L"git-cow.exe";
}

bool read_pid_file_info(const fs::path &p, long long *pid_out, uint64_t *creation_ticks_out) {
    if (pid_out) *pid_out = -1;
    if (creation_ticks_out) *creation_ticks_out = 0;
    std::string s;
    if (!read_text_file(p, &s)) return false;
    std::istringstream iss(s);
    long long pid = -1;
    if (!(iss >> pid) || pid <= 0) return false;
    if (pid_out) *pid_out = pid;
    uint64_t ct = 0;
    if (iss >> ct && creation_ticks_out) {
        *creation_ticks_out = ct;
    }
    return true;
}

long long read_pid_file(const fs::path &p) {
    long long pid = -1;
    read_pid_file_info(p, &pid, nullptr);
    return pid;
}

// Verify PID is alive, is actually cowgit.exe/git-cow.exe, and matches recorded creation timestamp (if any).
// Prevents TerminateProcess() on an innocent recycled PID after Windows reboot.
bool is_worker_pid_alive(long long pid, uint64_t expected_creation_ticks) {
    if (pid <= 0) return false;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, static_cast<DWORD>(pid));
    if (!h) return false;
    DWORD code = 0;
    bool alive = (GetExitCodeProcess(h, &code) != FALSE && code == STILL_ACTIVE);
    if (alive && expected_creation_ticks > 0) {
        const uint64_t cur_ct = get_process_creation_ticks(h);
        if (cur_ct != expected_creation_ticks) alive = false;
    }
    if (alive && !is_cowgit_process_handle(h)) {
        alive = false;
    }
    CloseHandle(h);
    return alive;
}

bool is_pid_alive(long long pid) {
    return is_worker_pid_alive(pid, 0);
}

bool is_reparse_point_w(const std::wstring &p) {
    DWORD a = GetFileAttributesW(p.c_str());
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}

void cleanup_dangling_mountpoint(const fs::path &mp) {
    const std::wstring wp = to_win_path(mp.string());
    if (!is_reparse_point_w(wp)) return;

    // Inspect the reparse point without enumerating directory entries (`\*`), which can
    // re-enter a dying Dokan VCB during post-crash / post-BSOD recovery.
    HANDLE rh = CreateFileW(
        wp.c_str(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    bool is_dokan_mp = false;
    if (rh != INVALID_HANDLE_VALUE) {
        is_dokan_mp = fastfs::security::is_dokan_volume_mount_point_handle(rh);
        CloseHandle(rh);
    }

    // Probe target availability with a metadata-only open (following the reparse point).
    HANDLE target = CreateFileW(
        wp.c_str(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (target != INVALID_HANDLE_VALUE) {
        CloseHandle(target);
        return; // still live
    }

    const DWORD err = GetLastError();
    if (is_dokan_mp ||
        err == ERROR_NO_SUCH_DEVICE ||
        err == ERROR_FILE_NOT_FOUND ||
        err == ERROR_PATH_NOT_FOUND ||
        err == ERROR_INVALID_FUNCTION ||
        err == ERROR_BAD_NETPATH) {
        RemoveDirectoryW(wp.c_str());
    }
}

std::atomic<HANDLE> g_worker_stop_event{nullptr};
std::atomic<HANDLE> g_worker_teardown_done_event{nullptr};

BOOL WINAPI worker_ctrl_handler(DWORD ctrl_type) {
    if (ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT ||
        ctrl_type == CTRL_CLOSE_EVENT || ctrl_type == CTRL_SHUTDOWN_EVENT ||
        ctrl_type == CTRL_LOGOFF_EVENT) {
        HANDLE ev = g_worker_stop_event.load();
        if (ev) SetEvent(ev);
        // Wait for clean Dokan/WinFsp unmount before returning on close/shutdown
        // so Windows does not kill the worker mid-DokanEventRelease (#1335).
        if (ctrl_type == CTRL_CLOSE_EVENT || ctrl_type == CTRL_SHUTDOWN_EVENT ||
            ctrl_type == CTRL_LOGOFF_EVENT) {
            HANDLE done = g_worker_teardown_done_event.load();
            if (done) WaitForSingleObject(done, 12000);
        }
        return TRUE;
    }
    return FALSE;
}

LRESULT CALLBACK worker_shutdown_wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_QUERYENDSESSION) {
        HANDLE ev = g_worker_stop_event.load();
        if (ev) SetEvent(ev);
        return TRUE;
    }
    if (msg == WM_ENDSESSION) {
        if (wp != FALSE) {
            HANDLE ev = g_worker_stop_event.load();
            if (ev) SetEvent(ev);
            HANDLE done = g_worker_teardown_done_event.load();
            if (done) WaitForSingleObject(done, 12000);
        }
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

bool env_flag_enabled_w(const wchar_t *name) {
    wchar_t buf[32]{};
    DWORD n = GetEnvironmentVariableW(name, buf, 32);
    if (n == 0 || n >= 32) return false;
    return wcscmp(buf, L"1") == 0 || _wcsicmp(buf, L"true") == 0 || _wcsicmp(buf, L"yes") == 0;
}

fs::path dokan_session_file_for_entry(const StoreEntry &entry) {
    return fs::path(entry.meta_dir_abs) / "dokan.active_session";
}

fs::path dokan_quarantine_file_for_root(const fs::path &cg_root) {
    return cg_root / "dokan.quarantine";
}

std::wstring infer_backend_plugin_dll(const std::wstring &source_path) {
    DWORD attr = GetFileAttributesW(source_path.c_str());
    if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        return {};
    }
    std::wstring low = source_path;
    for (wchar_t &c : low) {
        if (c >= L'A' && c <= L'Z') c = static_cast<wchar_t>(c - L'A' + L'a');
    }
    auto ends_with = [&](const wchar_t *suffix) {
        const size_t slen = std::wcslen(suffix);
        return low.size() >= slen && low.compare(low.size() - slen, slen, suffix) == 0;
    };
    if (ends_with(L".dwarfs") || ends_with(L".plyenv")) return L"dwarfs-backend.dll";
    if (ends_with(L".erofs")) return L"erofs-backend.dll";
    if (ends_with(L".sqsh") || ends_with(L".squashfs") || ends_with(L".sfs")) return L"squashfs-backend.dll";
    if (ends_with(L".wim") || ends_with(L".esd") || ends_with(L".swm")) return L"wim-backend.dll";
    if (ends_with(L".iso")) return L"iso-backend.dll";
    if (ends_with(L".ext2") || ends_with(L".ext3") || ends_with(L".ext4") ||
        ends_with(L".img") || ends_with(L".zst")) return L"ext2-backend.dll";
    if (ends_with(L".zip") || ends_with(L".tar") || ends_with(L".7z")) return L"archive-backend.dll";
    return {};
}

bool load_worker_plugins(const std::string &frontend,
                         bool need_git_backend,
                         const std::vector<SubmountSpec> &submounts,
                         std::unique_ptr<fastfs::runtime::PluginLoader> *loader_out,
                         std::string *err_out) {
    const std::wstring plugin_dir = fastfs::runtime::PluginLoader::executable_plugin_directory();
    if (plugin_dir.empty()) {
        if (err_out) *err_out = "unable to locate PlyFS plugins directory";
        return false;
    }
    auto loader = std::make_unique<fastfs::runtime::PluginLoader>(plugin_dir);
    std::vector<std::wstring> names;
    const std::string fe_lower = to_lower_ascii_str(frontend);
    if (fe_lower == "dokan") {
        fastfs::runtime::PluginLoader::append_allowed_name(&names, L"dokany-frontend.dll");
    } else if (fe_lower == "winfsp") {
        // Pre-load winfsp-x64.dll from WinFsp install dir so winfsp-frontend.dll resolves
        // its import even when `C:\Program Files (x86)\WinFsp\bin` is not on PATH.
        if (!GetModuleHandleW(L"winfsp-x64.dll")) {
            HMODULE hm = LoadLibraryW(L"winfsp-x64.dll");
            if (!hm) {
                wchar_t pf86[MAX_PATH]{};
                if (GetEnvironmentVariableW(L"ProgramFiles(x86)", pf86, MAX_PATH) > 0) {
                    hm = LoadLibraryW((std::wstring(pf86) + L"\\WinFsp\\bin\\winfsp-x64.dll").c_str());
                }
            }
            if (!hm) {
                wchar_t pf[MAX_PATH]{};
                if (GetEnvironmentVariableW(L"ProgramFiles", pf, MAX_PATH) > 0) {
                    LoadLibraryW((std::wstring(pf) + L"\\WinFsp\\bin\\winfsp-x64.dll").c_str());
                }
            }
        }
        fastfs::runtime::PluginLoader::append_allowed_name(&names, L"winfsp-frontend.dll");
    } else {
        fastfs::manifest::ManifestPluginEntry ext_entry;
        std::string merr;
        if (!find_external_frontend_entry(fe_lower, &ext_entry, &merr)) {
            if (err_out) {
                *err_out = merr.empty()
                    ? ("unsupported Windows cowgit frontend: " + frontend)
                    : ("cannot resolve frontend '" + frontend + "': " + merr);
            }
            return false;
        }
        names.push_back(ext_entry.plugin_dll);
    }
    if (need_git_backend) {
        fastfs::runtime::PluginLoader::append_allowed_name(&names, L"git-backend.dll");
    }
    for (const auto &sm : submounts) {
        const std::wstring dll = infer_backend_plugin_dll(sm.source_path);
        if (!dll.empty() && std::find(names.begin(), names.end(), dll) == names.end()) {
            fastfs::runtime::PluginLoader::append_allowed_name(&names, dll.c_str());
        }
    }
    for (const auto &n : names) {
        fastfs::runtime::PluginLoadResult res;
        std::string perr;
        if (!loader->load_fixed(n, true, &res, &perr)) {
            if (err_out) *err_out = "failed loading plugin " + wide_to_utf8(n) + ": " + perr;
            return false;
        }
    }
    if (loader_out) *loader_out = std::move(loader);
    return true;
}

std::string resolve_windows_frontend(const std::string &requested, std::string *err_out) {
    std::string req = to_lower_ascii_str(requested);
    fastfs::manifest::PluginManifest manifest;
    std::string manifest_err;
    const bool manifest_ok = load_cowgit_plugin_manifest(&manifest, &manifest_err);
    const auto ext_frontends = manifest_ok
        ? discover_available_external_frontends(manifest)
        : std::vector<fastfs::manifest::ManifestPluginEntry>{};

    auto has_ext = [&](const std::string &name) -> bool {
        for (const auto &e : ext_frontends) {
            if (e.frontend == name) return true;
        }
        return false;
    };

    if (req.empty() || req == "auto") {
        const std::string preferred = configured_preferred_windows_frontend();
        if (!preferred.empty()) {
            if (preferred == "winfsp" && is_winfsp_runtime_available()) return "winfsp";
            if (preferred == "dokan" && is_dokany_runtime_available()) return "dokan";
            if (has_ext(preferred)) return preferred;
        }
        if (is_winfsp_runtime_available()) return "winfsp";
        if (is_dokany_runtime_available()) return "dokan";
        if (!ext_frontends.empty()) return ext_frontends.front().frontend;
        if (err_out) {
            if (!manifest_ok && !manifest_err.empty()) {
                *err_out = "PlyFS plugin manifest validation failed: " + manifest_err +
                           " (reinstall or update cowgit.exe to match plugins/plugins.manifest)";
            } else {
                *err_out =
                    "CowGit writable workspaces on Windows require WinFsp (recommended), Dokany 2, "
                    "or an installed external frontend plugin.\n"
                    "  Install WinFsp: winget install WinFsp.WinFsp\n"
                    "  Or re-run PlyFS Setup with WinFsp / Dokany 2 enabled.\n"
                    "  (Note: Windows ProjFS is not used for writable CowGit mounts to avoid read-time hydration.)";
            }
        }
        return {};
    }
    if (req == "dokan" || req == "dokany") {
        if (!is_dokany_runtime_available()) {
            if (err_out) {
                *err_out = !manifest_ok
                    ? ("plugins.manifest unreadable: " + manifest_err)
                    : "Dokany 2 runtime (dokan2.dll) or dokany-frontend.dll is not installed";
            }
            return {};
        }
        return "dokan";
    }
    if (req == "winfsp") {
        if (!is_winfsp_runtime_available()) {
            if (err_out) {
                *err_out = !manifest_ok
                    ? ("plugins.manifest unreadable: " + manifest_err)
                    : "WinFsp runtime (winfsp-x64.dll) or winfsp-frontend.dll is not installed";
            }
            return {};
        }
        return "winfsp";
    }
    if (req == "projfs") {
        if (err_out) {
            *err_out = "ProjFS is intentionally not supported for writable CowGit mounts "
                       "(use --frontend winfsp, dokan, or an external frontend plugin)";
        }
        return {};
    }
    if (has_ext(req)) {
        return req;
    }
    if (err_out) {
        if (!manifest_ok && !manifest_err.empty()) {
            *err_out = "cannot resolve frontend '" + req + "' (plugins.manifest unreadable: " + manifest_err + ")";
        } else {
            *err_out = "unknown Windows frontend: " + req;
        }
    }
    return {};
}

std::string make_stop_event_name(const StoreEntry &entry) {
    return "Local\\CowGitStop_" + sanitize_slug(entry.id, "entry");
}

} // namespace

const char *default_platform_frontend() noexcept {
    thread_local std::string cached;
    std::string resolved = resolve_windows_frontend("auto", nullptr);
    if (resolved.empty()) resolved = "winfsp";
    cached = std::move(resolved);
    return cached.c_str();
}

EngineDoctorInfo engine_doctor() {
    EngineDoctorInfo info;
    info.platform = "windows";
    fastfs::manifest::PluginManifest manifest;
    std::string manifest_err;
    if (!load_cowgit_plugin_manifest(&manifest, &manifest_err)) {
        info.default_frontend = "winfsp";
        info.ready = false;
        info.detail = "Plugin manifest unreadable (" + manifest_err +
                      ") — cowgit.exe may be out of sync with plugins/plugins.manifest";
        return info;
    }

    const bool winfsp_ok = is_winfsp_runtime_available();
    const bool dokan_ok = is_dokany_runtime_available();
    const auto ext_frontends = discover_available_external_frontends(manifest);
    if (winfsp_ok) info.available_frontends.push_back("winfsp");
    if (dokan_ok) info.available_frontends.push_back("dokan");
    for (const auto &ext : ext_frontends) {
        info.available_frontends.push_back(ext.frontend);
    }

    info.default_frontend = default_platform_frontend();
    info.ready = winfsp_ok || dokan_ok || !ext_frontends.empty();

    std::vector<std::string> parts;
    if (winfsp_ok) parts.push_back("WinFsp");
    if (dokan_ok) {
        const auto dp = fastfs::security::probe_dokany_runtime();
        std::string d = "Dokany 2";
        if (dp.driver_version > 0 && dp.driver_version < 230) {
            d += " (OUTDATED <2.3.0)";
        }
        parts.push_back(std::move(d));
    }
    for (const auto &ext : ext_frontends) {
        parts.push_back(ext.display_name.empty() ? ext.frontend : ext.display_name);
    }
    if (!parts.empty()) {
        std::ostringstream os;
        for (size_t i = 0; i < parts.size(); ++i) {
            if (i > 0) os << ", ";
            os << parts[i];
        }
        os << " ready";
        info.detail = os.str();
    } else {
        info.detail = "No writable FUSE runtime detected (install WinFsp, Dokany 2, or an external frontend plugin)";
    }
    return info;
}

DokanQuarantineInfo engine_check_dokan_quarantine(const fs::path &cg_root,
                                                  const std::vector<StoreEntry> &entries) {
    const fs::path qfile = dokan_quarantine_file_for_root(cg_root);
    const auto now = fastfs::security::capture_dokan_boot_snapshot();
    for (const auto &e : entries) {
        (void)fastfs::security::inspect_dokan_active_session_and_trip(
            dokan_session_file_for_entry(e), qfile, now);
    }
    const auto st = fastfs::security::read_dokan_quarantine(qfile);
    DokanQuarantineInfo out;
    out.tripped = st.tripped;
    out.reason = st.reason;
    out.entry_id = st.entry_id;
    out.mount_point = st.mount_point;
    return out;
}

void engine_clear_dokan_quarantine(const fs::path &cg_root) {
    fastfs::security::clear_dokan_quarantine(dokan_quarantine_file_for_root(cg_root));
}

bool engine_cleanup_dangling_entry(const StoreEntry &entry,
                                   bool write_sentinel,
                                   std::string *err_out) {
    const fs::path pid_path = fs::path(entry.meta_dir_abs) / "mount.pid";
    const fs::path ready_path = fs::path(entry.meta_dir_abs) / "worker.ready";
    long long pid = -1;
    uint64_t pid_ct = 0;
    read_pid_file_info(pid_path, &pid, &pid_ct);
    if (!is_worker_pid_alive(pid, pid_ct)) {
        std::error_code ec;
        fs::remove(pid_path, ec);
        fs::remove(ready_path, ec);
        fastfs::security::clear_dokan_active_session(dokan_session_file_for_entry(entry));
        cleanup_dangling_mountpoint(fs::path(entry.mount_point_abs));
    }
    if (write_sentinel) {
        return write_unmounted_sentinel(entry, err_out);
    }
    return true;
}

int engine_run_worker(const std::vector<std::string> &args) {
    FrontendConfig cfg;
    std::string frontend_name = "winfsp";
    std::string ready_file;
    std::string stop_event_name;
    std::string dokan_session_file;
    std::string entry_id_arg;
    std::string index_cache_dir_arg;
    bool need_git = false;
    bool seed_index = false;
    bool bind_monitor = false;

    for (size_t i = 0; i < args.size(); ++i) {
        const std::string &a = args[i];
        auto next = [&]() -> std::string {
            return (i + 1 < args.size()) ? args[++i] : std::string{};
        };
        if (a == "--upper") {
            cfg.upper_path = to_win_path(next());
        } else if (a == "--upper-backend") {
            cfg.upper_backend_name = next();
        } else if (a == "--lower") {
            cfg.lower_paths.push_back(to_win_path(next()));
        } else if (a == "--lower-backend") {
            cfg.lower_backend_name = next();
        } else if (a == "--mount") {
            cfg.mount_point = to_win_path(next());
        } else if (a == "--frontend") {
            frontend_name = next();
        } else if (a == "--exclude-top") {
            cfg.exclude_top_names.push_back(utf8_to_wide(next()));
        } else if (a == "--extra-lower") {
            cfg.extra_lower_path = to_win_path(next());
        } else if (a == "--extra-include") {
            cfg.extra_include_prefixes.push_back(to_win_path(next()));
        } else if (a == "--submount") {
            const std::string spec = next();
            const size_t eq = spec.find('=');
            if (eq != std::string::npos && eq > 0 && eq + 1 < spec.size()) {
                SubmountSpec sm;
                sm.mount_prefix = to_win_path(spec.substr(0, eq));
                sm.source_path = to_win_path(spec.substr(eq + 1));
                cfg.submounts.push_back(std::move(sm));
            }
        } else if (a == "--gitfile-target") {
            cfg.virtual_gitfile_target = to_win_path(next());
        } else if (a == "--ready-file") {
            ready_file = next();
        } else if (a == "--stop-event") {
            stop_event_name = next();
        } else if (a == "--dokan-session-file") {
            dokan_session_file = next();
        } else if (a == "--entry-id") {
            entry_id_arg = next();
        } else if (a == "--bind-fsmonitor") {
            bind_monitor = true;
        } else if (a == "--seed-fresh-index") {
            seed_index = true;
        } else if (a == "--index-cache-dir") {
            index_cache_dir_arg = next();
        } else if (a == "--need-git") {
            need_git = true;
        }
    }

    auto signal_ready_file = [&](const std::string &status_text) {
        if (!ready_file.empty()) {
            write_text_file_atomic(fs::path(ready_file), status_text);
        }
    };

    if (!cfg.lower_paths.empty()) {
        cfg.lower_path = cfg.lower_paths.front();
    }
    if (cfg.upper_path.empty() || cfg.mount_point.empty() || cfg.lower_paths.empty()) {
        signal_ready_file("err:missing required worker arguments\n");
        return 2;
    }

    std::string err;
    std::unique_ptr<fastfs::runtime::PluginLoader> plugin_loader;
    if (!load_worker_plugins(frontend_name, need_git, cfg.submounts, &plugin_loader, &err)) {
        signal_ready_file("err:" + err + "\n");
        return 1;
    }

    const std::string fe_lower = to_lower_ascii_str(frontend_name);
    if (!vfsbridge_frontend_name_available(fe_lower.c_str())) {
        signal_ready_file("err:frontend not registered after plugin load: " + fe_lower + "\n");
        return 1;
    }

    if (cfg.lower_backend_name == "gitfs-detached" &&
        !vfsbridge_backend_registered_by_name("gitfs-detached")) {
        cfg.lower_backend_name = "gitfs";
    }
    std::string warning;
    if (bind_monitor) {
        if (fe_lower != "winfsp" || !cfg.extra_lower_path.empty() ||
            (cfg.lower_backend_name != "gitfs" && cfg.lower_backend_name != "gitfs-detached"))
            warning = "requires a WinFsp Git worktree without mutable --share-ignored";
        else
            warning = check_worktree_monitor(cfg.lower_path, self_exe_path());
        if (!warning.empty()) {
            bind_monitor = false;
            seed_index = seed_index && env_flag_enabled_w(L"COWGIT_EXPERIMENTAL_INDEX_SEED");
        }
    }
    const bool monitor_enabled = fe_lower == "winfsp" &&
        (bind_monitor || env_flag_enabled_w(L"COWGIT_EXPERIMENTAL_FSMONITOR"));
    const bool fresh_cursor = seed_index && monitor_enabled &&
        (bind_monitor || env_flag_enabled_w(L"COWGIT_EXPERIMENTAL_FSMONITOR_SEED"));
    if (seed_index && fe_lower == "winfsp" && cfg.lower_backend_name == "gitfs" &&
        cfg.lower_paths.size() == 1 && cfg.lower_path == cfg.virtual_gitfile_target &&
        cfg.extra_lower_path.empty() && cfg.submounts.empty() && cfg.exclude_top_names.empty()) {
        std::error_code ec;
        if (fs::is_empty(cfg.upper_path, ec) && !ec) {
            if (!index_cache_dir_arg.empty()) {
                set_index_seed_cache_dir(fs::path(index_cache_dir_arg));
            }
            // Private to this one-mount worker. Use the backend that WinFsp
            // will actually mount, before it can serve any user writes.
            BackendDescriptor fresh;
            fresh.name = "cowgit-fresh";
            fresh.capabilities |= BACKEND_CAP_DYNAMIC_METADATA;
            fresh.creator = fresh_cursor ? create_monitored_git_lower : create_fresh_git_lower;
            vfsbridge_register_backend_desc(fresh);
            cfg.lower_backend_name = fresh.name;
        }
    }

    if (cfg.upper_backend_name.empty()) {
        wchar_t ub_buf[64]{};
        const DWORD ub_n = GetEnvironmentVariableW(L"COWGIT_UPPER_BACKEND", ub_buf, 64);
        if (ub_n > 0 && ub_n < 64) {
            cfg.upper_backend_name = to_lower_ascii_str(wide_to_utf8(ub_buf));
        }
    }

    std::string fe_err;
    auto fe = create_vfsbridge_by_name(fe_lower.c_str(), cfg, &fe_err);
    if (!fe) {
        signal_ready_file("err:create_vfsbridge_by_name failed" +
                          (fe_err.empty() ? std::string{} : (": " + fe_err)) + "\n");
        return 1;
    }

    if (fe->mount() != 0) {
        signal_ready_file("err:frontend mount() failed: " + fe->last_error() + "\n");
        return 1;
    }

    HANDLE stop_ev = nullptr;
    if (!stop_event_name.empty()) {
        stop_ev = CreateEventW(nullptr, TRUE, FALSE, utf8_to_wide(stop_event_name).c_str());
    } else {
        stop_ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    }
    HANDLE teardown_done_ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    g_worker_stop_event.store(stop_ev);
    g_worker_teardown_done_event.store(teardown_done_ev);
    SetConsoleCtrlHandler(worker_ctrl_handler, TRUE);
    // Tear down before late-stage OS shutdown kills detached workers abruptly.
    SetProcessShutdownParameters(0x280, SHUTDOWN_NORETRY);

    // Detached workers have no console, so SetConsoleCtrlHandler never receives
    // logoff/shutdown events. Run a lightweight hidden window to catch
    // WM_QUERYENDSESSION / WM_ENDSESSION and cleanly unmount Dokan before exit.
    std::atomic<HWND> shutdown_hwnd{nullptr};
    std::thread shutdown_watcher([&]() {
        WNDCLASSW wc{};
        wc.lpfnWndProc = worker_shutdown_wnd_proc;
        wc.hInstance = GetModuleHandleW(nullptr);
        wc.lpszClassName = L"CowGitMountWorkerShutdownWatcher";
        RegisterClassW(&wc);
        HWND hwnd = CreateWindowExW(
            0, wc.lpszClassName, L"", 0, 0, 0, 0, 0,
            nullptr, nullptr, wc.hInstance, nullptr);
        if (!hwnd) return;
        shutdown_hwnd.store(hwnd);
        MSG msg{};
        while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        DestroyWindow(hwnd);
        shutdown_hwnd.store(nullptr);
    });

    auto stop_shutdown_watcher = [&]() {
        if (teardown_done_ev) SetEvent(teardown_done_ev);
        HWND hwnd = shutdown_hwnd.load();
        if (hwnd) PostMessageW(hwnd, WM_QUIT, 0, 0);
        if (shutdown_watcher.joinable()) shutdown_watcher.join();
    };

    std::atomic<int> run_rc{0};
    std::atomic<bool> run_done{false};
    std::thread runner([&]() {
        run_rc.store(fe->run());
        run_done.store(true);
        if (stop_ev) SetEvent(stop_ev);
    });

    const int wrc = fe->wait_ready(20000);
    if (wrc != 0 || run_done.load()) {
        const std::string detail = fe->last_error().empty()
                                       ? ("wait_ready rc=" + std::to_string(wrc))
                                       : fe->last_error();
        signal_ready_file("err:" + detail + "\n");
        fe->stop();
        if (runner.joinable()) runner.join();
        fe->unmount();
        if (!dokan_session_file.empty()) {
            fastfs::security::clear_dokan_active_session(fs::path(dokan_session_file));
        }
        stop_shutdown_watcher();
        g_worker_stop_event.store(nullptr);
        g_worker_teardown_done_event.store(nullptr);
        if (stop_ev) CloseHandle(stop_ev);
        if (teardown_done_ev) CloseHandle(teardown_done_ev);
        return 1;
    }

    if (fe_lower == "dokan" && !dokan_session_file.empty()) {
        const auto snap = fastfs::security::capture_dokan_boot_snapshot();
        fastfs::security::DokanActiveSessionRecord rec{};
        rec.pid = static_cast<uint64_t>(GetCurrentProcessId());
        rec.boot_wall_sec = snap.boot_wall_sec;
        rec.uptime_ms = snap.uptime_ms;
        rec.started_unix_sec = snap.now_unix_sec;
        rec.entry_id = entry_id_arg;
        rec.mount_point = wide_to_utf8(cfg.mount_point);
        (void)fastfs::security::write_dokan_active_session(fs::path(dokan_session_file), rec);
    }

    std::unique_ptr<WorktreeMonitor> monitor;
    const bool detached_clock =
        (cfg.lower_backend_name == "cowgit-fresh" || cfg.lower_backend_name == "gitfs-detached");
    if (monitor_enabled &&
        (detached_clock || cfg.lower_backend_name == "gitfs")) {
        monitor = start_worktree_monitor(*fe, cfg.mount_point, cfg.upper_path, cfg.lower_path,
                                         fresh_cursor, detached_clock);
    }
    if (bind_monitor) {
        warning = monitor ? bind_worktree_monitor(cfg.lower_path, self_exe_path())
                          : "no eligible WinFsp monitor (check checkout and Git settings)";
    }
    if (!warning.empty()) warning = "FSMonitor not configured: " + warning;
    signal_ready_file("ok\n" + warning);

    if (stop_ev) {
        WaitForSingleObject(stop_ev, INFINITE);
    }

    if (bind_monitor && warning.empty()) unbind_worktree_monitor(cfg.lower_path);
    monitor.reset();
    fe->stop();
    if (runner.joinable()) runner.join();
    fe->unmount();
    fe.reset();
    if (!dokan_session_file.empty()) {
        fastfs::security::clear_dokan_active_session(fs::path(dokan_session_file));
    }

    stop_shutdown_watcher();
    g_worker_stop_event.store(nullptr);
    g_worker_teardown_done_event.store(nullptr);
    if (stop_ev) CloseHandle(stop_ev);
    if (teardown_done_ev) CloseHandle(teardown_done_ev);
    plugin_loader.reset();
    return run_rc.load();
}

std::vector<LockHolderInfo> engine_list_lock_holders(const fs::path &mp) {
    std::vector<LockHolderInfo> out;
    std::vector<std::wstring> probes;
    std::error_code ec;
    const fs::path sent = mp / kSentinelFileName;
    if (fs::is_regular_file(sent, ec)) {
        probes.push_back(to_win_path(sent.string()));
    }
    if (fs::is_directory(mp, ec)) {
        for (const auto &it : fs::directory_iterator(mp, ec)) {
            if (ec) break;
            std::error_code fec;
            if (it.is_regular_file(fec)) {
                const std::wstring wp = to_win_path(it.path().string());
                if (std::find(probes.begin(), probes.end(), wp) == probes.end()) {
                    probes.push_back(wp);
                    if (probes.size() >= 16) break;
                }
            }
        }
    }
    if (probes.empty()) {
        return out;
    }

    DWORD session = 0;
    WCHAR session_key[CCH_RM_SESSION_KEY + 1]{};
    if (RmStartSession(&session, 0, session_key) != ERROR_SUCCESS) {
        return out;
    }
    std::vector<LPCWSTR> ptrs;
    ptrs.reserve(probes.size());
    for (const auto &s : probes) ptrs.push_back(s.c_str());

    if (RmRegisterResources(session, static_cast<UINT>(ptrs.size()), ptrs.data(),
                            0, nullptr, 0, nullptr) == ERROR_SUCCESS) {
        UINT needed = 0;
        UINT count = 0;
        DWORD reasons = RmRebootReasonNone;
        if (RmGetList(session, &needed, &count, nullptr, &reasons) == ERROR_MORE_DATA && needed > 0) {
            std::vector<RM_PROCESS_INFO> infos(needed);
            count = needed;
            if (RmGetList(session, &needed, &count, infos.data(), &reasons) == ERROR_SUCCESS && count > 0) {
                for (UINT i = 0; i < count; ++i) {
                    LockHolderInfo h;
                    h.pid = static_cast<long long>(infos[i].Process.dwProcessId);
                    h.app_name = wide_to_utf8(infos[i].strAppName);
                    out.push_back(std::move(h));
                }
            }
        }
    }
    RmEndSession(session);
    return out;
}

std::string engine_last_mount_warning() {
    return g_last_mount_warning;
}

std::string describe_mountpoint_lock_holders(const fs::path &mp) {
    const auto holders = engine_list_lock_holders(mp);
    if (holders.empty()) return {};
    std::ostringstream os;
    os << " (locked by: ";
    for (size_t i = 0; i < holders.size(); ++i) {
        if (i > 0) os << ", ";
        os << holders[i].app_name << " [PID " << holders[i].pid << "]";
    }
    os << "; close or cd out of the mountpoint and retry)";
    return os.str();
}

bool parent_job_kills_children_on_close() {
    BOOL in_job = FALSE;
    if (!IsProcessInJob(GetCurrentProcess(), nullptr, &in_job) || !in_job) {
        return false;
    }
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION info{};
    DWORD ret_len = 0;
    if (!QueryInformationJobObject(nullptr, JobObjectExtendedLimitInformation,
                                   &info, sizeof(info), &ret_len)) {
        return true; // conservative: inside an opaque restricted job
    }
    return (info.BasicLimitInformation.LimitFlags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE) != 0;
}

bool engine_mount(const StoreEntry &entry,
                  const MountOptions &opts,
                  std::string *err_out) {
    g_last_mount_warning.clear();
    const MountStatus st = engine_status(entry);
    if (st.mounted) {
        if (opts.fsmonitor)
            g_last_mount_warning = "Already mounted; unmount before requesting --fsmonitor";
        return true;
    }
    if (entry.kind == EntryKind::Worktree && !unbind_worktree_monitor(entry.git_dir_abs)) {
        if (err_out) *err_out = "cannot remove previous CowGit FSMonitor setting; check config.worktree";
        return false;
    }

    const std::string frontend = resolve_windows_frontend(
        opts.frontend.empty() ? entry.frontend : opts.frontend, err_out);
    if (frontend.empty()) return false;

    const fs::path mp(entry.mount_point_abs);
    cleanup_dangling_mountpoint(mp);

    // Dokany 2 requires an existing empty directory; WinFsp requires a non-existent path.
    const bool remove_dir = (frontend == "winfsp");
    if (!prepare_mountpoint_for_mount(mp, remove_dir, err_out)) {
        if (err_out) {
            const std::string holders = describe_mountpoint_lock_holders(mp);
            if (!holders.empty()) *err_out += holders;
        }
        return false;
    }

    std::error_code ec;
    fs::create_directories(entry.cow_dir_abs, ec);
    fs::create_directories(entry.meta_dir_abs, ec);

    const fs::path ready_path = fs::path(entry.meta_dir_abs) / "worker.ready";
    const fs::path pid_path = fs::path(entry.meta_dir_abs) / "mount.pid";
    const fs::path event_path = fs::path(entry.meta_dir_abs) / "mount.event";
    const fs::path fe_path = fs::path(entry.meta_dir_abs) / "mount.frontend";
    fs::remove(ready_path, ec);

    const std::string stop_event_name = make_stop_event_name(entry);
    const std::wstring exe = self_exe_path();
    if (exe.empty()) {
        if (err_out) *err_out = "failed resolving cowgit executable path";
        return false;
    }

    std::vector<std::string> wargs;
    wargs.push_back("_mount-worker");
    wargs.push_back("--frontend");
    wargs.push_back(frontend);
    wargs.push_back("--upper");
    wargs.push_back(entry.cow_dir_abs);
    {
        std::string upper_bk = !opts.upper_backend.empty() ? opts.upper_backend : entry.upper_backend;
        if (upper_bk.empty() && fs::is_regular_file(fs::path(entry.cow_dir_abs) / "upper.slab", ec)) {
            upper_bk = "slab";
        }
        if (!upper_bk.empty() && upper_bk != "ntfs" && upper_bk != "auto") {
            wargs.push_back("--upper-backend");
            wargs.push_back(upper_bk);
        }
    }
    wargs.push_back("--mount");
    wargs.push_back(entry.mount_point_abs);
    wargs.push_back("--ready-file");
    wargs.push_back(to_generic_string(ready_path));
    wargs.push_back("--stop-event");
    wargs.push_back(stop_event_name);
    if (frontend == "dokan") {
        wargs.push_back("--dokan-session-file");
        wargs.push_back(to_generic_string(dokan_session_file_for_entry(entry)));
        wargs.push_back("--entry-id");
        wargs.push_back(entry.id);
    }

    if (entry.kind == EntryKind::Sandbox) {
        if (entry.git_dir_abs.empty()) {
            // Non-Git general directory sandbox (Phase 3): plain NTFS lower without .git virtualization.
            wargs.push_back("--lower");
            wargs.push_back(entry.base_repo);
            wargs.push_back("--lower-backend");
            wargs.push_back("ntfs");
        } else if (opts.base_is_managed_repo) {
            // Base is a managed repo: mount sandbox HEAD gitdir (+ base cow/ if include_dirty)
            wargs.push_back("--need-git");
            wargs.push_back("--lower");
            wargs.push_back(entry.git_dir_abs);
            wargs.push_back("--lower-backend");
            wargs.push_back("gitfs");
            if (entry.include_dirty && !opts.base_repo_cow_dir.empty() &&
                fs::is_directory(opts.base_repo_cow_dir, ec)) {
                wargs.push_back("--lower");
                wargs.push_back(opts.base_repo_cow_dir);
            }
            wargs.push_back("--exclude-top");
            wargs.push_back(".git");
        } else if (entry.include_dirty) {
            // Native Git repo with dirty edits + ignored deps: force NTFS backend + exclude .git
            wargs.push_back("--lower");
            wargs.push_back(entry.base_repo);
            wargs.push_back("--lower-backend");
            wargs.push_back("ntfs");
            wargs.push_back("--exclude-top");
            wargs.push_back(".git");
        } else {
            // Clean committed tree only (use sandbox git_dir_abs so native worktrees/gitfiles also work)
            wargs.push_back("--need-git");
            wargs.push_back("--lower");
            wargs.push_back(entry.git_dir_abs);
            wargs.push_back("--lower-backend");
            wargs.push_back("gitfs");
        }
        if (!entry.git_dir_abs.empty()) {
            wargs.push_back("--gitfile-target");
            wargs.push_back(entry.git_dir_abs);
        }
    } else if (entry.kind == EntryKind::Worktree) {
        wargs.push_back("--need-git");
        wargs.push_back("--lower");
        wargs.push_back(entry.git_dir_abs);
        wargs.push_back("--lower-backend");
        const bool checkout_clock = frontend == "winfsp" && entry.branch.empty() &&
            entry.share_ignored.empty() && entry.env_submounts.empty() &&
            (opts.fsmonitor || env_flag_enabled_w(L"COWGIT_EXPERIMENTAL_INDEX_SEED"));
        const bool reuse_clock = checkout_clock && !opts.fresh_worktree &&
            fs::is_regular_file(fs::path(entry.git_dir_abs) / kCheckoutClockMarker, ec);
        wargs.push_back(reuse_clock ? "gitfs-detached" : "gitfs");
        if (opts.fsmonitor) wargs.push_back("--bind-fsmonitor");
        if (checkout_clock && opts.fresh_worktree) {
            wargs.push_back("--seed-fresh-index");
            if (!entry.store_dir_abs.empty()) {
                const fs::path cache_dir = fs::path(entry.store_dir_abs).parent_path().parent_path() / "cache" / "index";
                wargs.push_back("--index-cache-dir");
                wargs.push_back(to_generic_string(cache_dir));
            }
        }
        if (!entry.share_ignored.empty()) {
            wargs.push_back("--extra-lower");
            wargs.push_back(entry.base_repo);
            for (const auto &inc : entry.share_ignored) {
                wargs.push_back("--extra-include");
                wargs.push_back(inc);
            }
        }
        wargs.push_back("--gitfile-target");
        wargs.push_back(entry.git_dir_abs);
    } else {
        // Managed Repo
        wargs.push_back("--need-git");
        wargs.push_back("--lower");
        wargs.push_back(entry.git_dir_abs);
        wargs.push_back("--lower-backend");
        wargs.push_back("gitfs");
        wargs.push_back("--gitfile-target");
        wargs.push_back(entry.git_dir_abs);
    }

    for (const auto &sm : entry.env_submounts) {
        wargs.push_back("--submount");
        wargs.push_back(sm);
    }

    std::wstring cmdline = quote_win_arg(exe);
    for (const auto &a : wargs) {
        cmdline.push_back(L' ');
        cmdline += quote_win_arg(utf8_to_wide(a));
    }

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    std::vector<wchar_t> cmd_buf(cmdline.begin(), cmdline.end());
    cmd_buf.push_back(L'\0');

    const DWORD base_flags = DETACHED_PROCESS | CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP;
    bool broke_away = true;
    BOOL ok = CreateProcessW(exe.c_str(), cmd_buf.data(), nullptr, nullptr, FALSE,
                             base_flags | CREATE_BREAKAWAY_FROM_JOB, nullptr, nullptr, &si, &pi);
    if (!ok) {
        broke_away = false;
        // Fallback when parent Job Object disallows CREATE_BREAKAWAY_FROM_JOB
        cmd_buf.assign(cmdline.begin(), cmdline.end());
        cmd_buf.push_back(L'\0');
        ok = CreateProcessW(exe.c_str(), cmd_buf.data(), nullptr, nullptr, FALSE,
                            base_flags, nullptr, nullptr, &si, &pi);
    }
    if (!ok) {
        if (err_out) *err_out = "CreateProcessW failed spawning cowgit mount worker (err=" +
                                std::to_string(GetLastError()) + ")";
        return false;
    }
    if (!broke_away && parent_job_kills_children_on_close()) {
        g_last_mount_warning =
            "parent Windows Job Object forbids CREATE_BREAKAWAY_FROM_JOB and sets KILL_ON_JOB_CLOSE; "
            "this mount worker will exit when the current shell/command exits. "
            "Use `cowgit mcp` (long-lived server) or keep the host shell/daemon alive while using the mount.";
    }

    const long long worker_pid = static_cast<long long>(pi.dwProcessId);
    const uint64_t worker_ct = get_process_creation_ticks(pi.hProcess);
    write_text_file_atomic(
        pid_path,
        worker_ct > 0 ? (std::to_string(worker_pid) + " " + std::to_string(worker_ct) + "\n")
                      : (std::to_string(worker_pid) + "\n"));
    write_text_file_atomic(event_path, stop_event_name + "\n");
    write_text_file_atomic(fe_path, frontend + "\n");

    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(opts.timeout_ms > 0 ? opts.timeout_ms : 10000);
    std::string ready_content;
    bool ready_ok = false;
    bool worker_exited = false;
    DWORD worker_exit_code = 0;
    while (std::chrono::steady_clock::now() < deadline) {
        if (read_text_file(ready_path, &ready_content) && !ready_content.empty()) {
            if (ready_content.rfind("ok", 0) == 0) {
                ready_ok = true;
            }
            break;
        }
        DWORD wait_rc = WaitForSingleObject(pi.hProcess, 50);
        if (wait_rc == WAIT_OBJECT_0) {
            worker_exited = true;
            GetExitCodeProcess(pi.hProcess, &worker_exit_code);
            // Re-read ready file in case worker wrote error right before exit
            read_text_file(ready_path, &ready_content);
            if (!ready_content.empty() && ready_content.rfind("ok", 0) == 0) {
                ready_ok = true;
            }
            break;
        }
    }

    CloseHandle(pi.hThread);
    if (!ready_ok) {
        DWORD code = 0;
        if (GetExitCodeProcess(pi.hProcess, &code) && code == STILL_ACTIVE) {
            HANDLE ev = OpenEventW(EVENT_MODIFY_STATE, FALSE, utf8_to_wide(stop_event_name).c_str());
            if (ev) {
                SetEvent(ev);
                CloseHandle(ev);
            }
            WaitForSingleObject(pi.hProcess, 2000);
        }
        CloseHandle(pi.hProcess);
        fs::remove(pid_path, ec);
        if (err_out) {
            if (ready_content.rfind("err:", 0) == 0) {
                std::string msg = ready_content.substr(4);
                while (!msg.empty() && (msg.back() == '\n' || msg.back() == '\r')) msg.pop_back();
                *err_out = msg;
            } else if (worker_exited) {
                *err_out = "Windows cowgit mount worker (" + frontend +
                           ") exited prematurely (code=" + std::to_string(worker_exit_code) + ")";
            } else {
                *err_out = "timed out waiting for Windows cowgit mount worker (" + frontend + ")";
            }
        }
        return false;
    }

    CloseHandle(pi.hProcess);
    if (ready_content.rfind("ok\n", 0) == 0 && ready_content.size() > 3) {
        if (!g_last_mount_warning.empty()) g_last_mount_warning += "; ";
        g_last_mount_warning += ready_content.substr(3);
    }
    return true;
}

bool engine_unmount(const StoreEntry &entry,
                    bool write_sentinel,
                    std::string *err_out) {
    const fs::path pid_path = fs::path(entry.meta_dir_abs) / "mount.pid";
    const fs::path event_path = fs::path(entry.meta_dir_abs) / "mount.event";
    const fs::path fe_path = fs::path(entry.meta_dir_abs) / "mount.frontend";
    const fs::path ready_path = fs::path(entry.meta_dir_abs) / "worker.ready";
    long long pid = -1;
    uint64_t pid_ct = 0;
    read_pid_file_info(pid_path, &pid, &pid_ct);
    const bool worker_alive = is_worker_pid_alive(pid, pid_ct);

    std::string active_fe = entry.frontend;
    if (read_text_file(fe_path, &active_fe)) {
        while (!active_fe.empty() && (active_fe.back() == '\n' || active_fe.back() == '\r')) {
            active_fe.pop_back();
        }
    }
    const bool is_dokan_fe = (active_fe == "dokan" || active_fe == "dokany");
    // Give Dokan workers a longer graceful teardown window to avoid mid-unmount
    // TerminateProcess triggering dokan2.sys DokanEventRelease races (#1335).
    const DWORD unmount_wait_ms = is_dokan_fe ? 25000 : 5000;

    std::string ev_name;
    if (read_text_file(event_path, &ev_name)) {
        while (!ev_name.empty() && (ev_name.back() == '\n' || ev_name.back() == '\r')) ev_name.pop_back();
    }
    if (ev_name.empty()) ev_name = make_stop_event_name(entry);

    if (HANDLE ev = OpenEventW(EVENT_MODIFY_STATE, FALSE, utf8_to_wide(ev_name).c_str())) {
        SetEvent(ev);
        CloseHandle(ev);
    }

    if (worker_alive && pid > 0) {
        HANDLE hp = OpenProcess(SYNCHRONIZE | PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
                                FALSE, static_cast<DWORD>(pid));
        if (hp && is_cowgit_process_handle(hp) &&
            (pid_ct == 0 || get_process_creation_ticks(hp) == pid_ct)) {
            DWORD w = WaitForSingleObject(hp, unmount_wait_ms);
            if (w == WAIT_TIMEOUT) {
                if (is_dokan_fe && !env_flag_enabled_w(L"PLYFS_DOKANY_ALLOW_FORCE_KILL")) {
                    CloseHandle(hp);
                    if (err_out) {
                        *err_out = "Dokany worker PID " + std::to_string(pid) +
                                   " did not exit within " + std::to_string(unmount_wait_ms / 1000) +
                                   "s; refusing TerminateProcess to avoid dokan2.sys BSOD (#1335)" +
                                   describe_mountpoint_lock_holders(fs::path(entry.mount_point_abs)) +
                                   " (set PLYFS_DOKANY_ALLOW_FORCE_KILL=1 to override)";
                    }
                    return false;
                }
                TerminateProcess(hp, 1);
                WaitForSingleObject(hp, 2000);
            }
        }
        if (hp) CloseHandle(hp);
    }

    std::error_code ec;
    fs::remove(pid_path, ec);
    fs::remove(ready_path, ec);
    fastfs::security::clear_dokan_active_session(dokan_session_file_for_entry(entry));

    const fs::path mp(entry.mount_point_abs);
    cleanup_dangling_mountpoint(mp);

    // Wait for OS mountpoint tear-down to settle so immediate same-path reuse
    // does not race with WinFsp/Dokan kernel namespace release.
    const std::wstring wmp = to_win_path(entry.mount_point_abs);
    for (int i = 0; i < 40; ++i) {
        const DWORD attrs = GetFileAttributesW(wmp.c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES) break;
        if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0) {
            if (is_dokan_fe) break;
            // WinFsp mountpoint should disappear once torn down; try removing stale empty dir.
            if (RemoveDirectoryW(wmp.c_str()) || GetLastError() == ERROR_FILE_NOT_FOUND) break;
        } else {
            cleanup_dangling_mountpoint(mp);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }

    if (entry.kind == EntryKind::Worktree && !unbind_worktree_monitor(entry.git_dir_abs)) {
        if (err_out) *err_out = "unmounted but could not remove CowGit FSMonitor; resolve config.worktree conflict and retry unmount";
        return false;
    }
    if (write_sentinel) {
        if (!write_unmounted_sentinel(entry, err_out)) {
            return false;
        }
    }
    return true;
}

MountStatus engine_status(const StoreEntry &entry) {
    MountStatus st;
    const fs::path pid_path = fs::path(entry.meta_dir_abs) / "mount.pid";
    const fs::path fe_path = fs::path(entry.meta_dir_abs) / "mount.frontend";
    uint64_t pid_ct = 0;
    read_pid_file_info(pid_path, &st.pid, &pid_ct);
    if (read_text_file(fe_path, &st.frontend)) {
        while (!st.frontend.empty() && (st.frontend.back() == '\n' || st.frontend.back() == '\r')) {
            st.frontend.pop_back();
        }
    }
    if (st.frontend.empty()) st.frontend = entry.frontend.empty() ? default_platform_frontend() : entry.frontend;

    const bool alive = is_worker_pid_alive(st.pid, pid_ct);
    if (!alive) st.pid = -1;
    const bool mp_reparse = is_reparse_point_w(to_win_path(entry.mount_point_abs));
    st.mounted = alive && mp_reparse;
    if (st.mounted) {
        st.detail = "mounted (" + st.frontend + ")";
    } else if (alive) {
        st.detail = "starting/degraded (" + st.frontend + ")";
    } else {
        st.detail = "unmounted";
    }
    return st;
}

bool engine_preflight_inplace_convert(const fs::path &repo_path,
                                      std::string *err_out) {
    const fs::path abs_repo = normalize_abs_path(repo_path);
    const fs::path cwd = normalize_abs_path(fs::current_path());

    // 1. Fail-fast CWD check (case-insensitive on Windows)
    auto to_lower = [](std::string s) {
        for (char &c : s) {
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        }
        return s;
    };
    const std::string repo_s = to_lower(to_generic_string(abs_repo));
    const std::string cwd_s = to_lower(to_generic_string(cwd));
    if (cwd_s == repo_s ||
        (cwd_s.size() > repo_s.size() &&
         cwd_s.compare(0, repo_s.size(), repo_s) == 0 &&
         cwd_s[repo_s.size()] == '/')) {
        if (err_out) {
            *err_out = "cannot run `convert --in-place` while your shell is inside the target repository.\n"
                       "Please `cd ..` first and re-run: cowgit convert --in-place \"" +
                       abs_repo.string() + "\"";
        }
        return false;
    }

    // 2. Restart Manager check for processes holding locks on `.git/HEAD`, `.git/index`, `.git/config`
    DWORD session = 0;
    WCHAR session_key[CCH_RM_SESSION_KEY + 1]{};
    if (RmStartSession(&session, 0, session_key) == ERROR_SUCCESS) {
        std::vector<std::wstring> probe_files;
        for (const char *rel : {".git/HEAD", ".git/index", ".git/config"}) {
            const fs::path fp = abs_repo / rel;
            std::error_code ec;
            if (fs::is_regular_file(fp, ec)) {
                probe_files.push_back(to_win_path(fp.string()));
            }
        }
        std::vector<LPCWSTR> ptrs;
        for (const auto &f : probe_files) ptrs.push_back(f.c_str());

        if (!ptrs.empty() &&
            RmRegisterResources(session, static_cast<UINT>(ptrs.size()), ptrs.data(),
                                0, nullptr, 0, nullptr) == ERROR_SUCCESS) {
            UINT needed = 0;
            UINT count = 0;
            DWORD reboot_reasons = RmRebootReasonNone;
            DWORD rrc = RmGetList(session, &needed, &count, nullptr, &reboot_reasons);
            if (rrc == ERROR_MORE_DATA && needed > 0) {
                std::vector<RM_PROCESS_INFO> infos(needed);
                count = needed;
                if (RmGetList(session, &needed, &count, infos.data(), &reboot_reasons) == ERROR_SUCCESS &&
                    count > 0) {
                    std::ostringstream os;
                    os << "repository has open file handles that would block in-place conversion:\n";
                    for (UINT i = 0; i < count; ++i) {
                        os << "  - " << wide_to_utf8(infos[i].strAppName)
                           << " (PID " << infos[i].Process.dwProcessId << ")\n";
                    }
                    os << "Close those processes (e.g. VS Code / Explorer / terminal) and retry,\n"
                       << "or use zero-touch `cowgit sandbox` / `cowgit import` instead.";
                    RmEndSession(session);
                    if (err_out) *err_out = os.str();
                    return false;
                }
            }
        }
        RmEndSession(session);
    }

    // 3. Exclusive handle probe on `.git` directory to confirm renameability
    const std::wstring git_w = to_win_path((abs_repo / ".git").string());
    HANDLE h = CreateFileW(git_w.c_str(), DELETE | FILE_READ_ATTRIBUTES,
                           0 /* exclusive */, nullptr, OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        const DWORD e = GetLastError();
        if (e == ERROR_SHARING_VIOLATION || e == ERROR_LOCK_VIOLATION) {
            if (err_out) {
                *err_out = "cannot acquire exclusive lock on " + (abs_repo / ".git").string() +
                           " (another process/editor/terminal is holding a handle).\n"
                           "Close editors/terminals inside the repo and retry, or use `cowgit sandbox` / `cowgit import`.";
            }
            return false;
        }
    } else {
        CloseHandle(h);
    }

    return true;
}

} // namespace cowgit
