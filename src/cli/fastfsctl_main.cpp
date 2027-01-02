/**
 * @file fastfsctl_main.cpp
 *
 * FA06 的公共 CLI 入口。当前发布 probe、受限 readonly ProjFS mount、只读 list、
 * 基于 immutable mount plan/outbox 的 mount status/unmount、outbox-keyed operation status，
 * 以及受控 readonly ProjFS run。
 */

#include "backends/common/http_range_port.h"
#include "backends/common/network_url_auth.h"
#include "backends/common/io_diagnostics.h"
#include "backends/sftp/sftp_uri.h"
#include "runtime/mount_plan/format_probe.h"
#include "runtime/mount_plan/container_inspect.h"
#include "runtime/manifest/plugin_manifest.h"
#include "../control_sdk/fastfs_control_sdk.h"
#include "runtime/manager/manager_client.h"
#include "runtime/manager/caller_mount_outbox.h"
#include "runtime/security/mount_policy.h"
#include "runtime/security/trusted_driver_dll.h"
#include "runtime/security/volume_mount_reparse.h"
#include "runtime/security/projfs_preflight.h"
#include "runtime/manager/manager_instance.h"
#include "runtime/manager/manager_runtime.h"
#include "runtime/config/plyfs_config.h"
#include "runtime/config/adjacent_mount_registry.h"
#include "runtime/config/mount_ux_helpers.h"
#include "runtime/worker/mount_plan_codec.h"
#include "runtime/worker/service_owned_frontend_policy.h"
#ifdef PLYFS_CLI_BRAND
#include "frontends/fuse_wire/fuse_wire_posix_fs.h"
#include "runtime/plugin/plugin_loader.h"
#include "vfsbridge/posix_backend_adapter.h"
#include "vfsbridge/vfsbridge.h"
#include "unionfs/cow_cli.h"
#include <mutex>
#endif

#include "plyfs_cli_help.h"
#include "edition_guidance.h"
#include "doctor_smoke.h"
#include "update_cmd.h"
#include "plyrun_interop.h"
#include "unmount_dump.h"
#include <io.h>
#include <iostream>
#include "sshfs_args.h"

#include <windows.h>
#include <bcrypt.h>
#include <shellapi.h>

#include <atomic>
#include <cctype>
#include <climits>
#include <clocale>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <cwctype>
#include <string>
#include <utility>
#include <vector>

namespace {

#ifdef PLYFS_CLI_BRAND
constexpr const char *kCliName = "plyfs";
constexpr bool kIsPlyfs = true;
#define PLYFS_CLI_PREFIX "plyfs: "
#else
constexpr const char *kCliName = "fastfsctl";
constexpr bool kIsPlyfs = false;
#define PLYFS_CLI_PREFIX "fastfsctl: "
#endif

enum class ExitCode : int {
    Ok = 0,
    Usage = 2,
    SourceRejected = 4,
    ManagerRejected = 5,
};

struct ScopedCliSourceReadLock final {
    HANDLE handle = INVALID_HANDLE_VALUE;
    explicit ScopedCliSourceReadLock(const std::wstring &raw_source) noexcept
    {
        if (raw_source.empty() || raw_source.find(L"://") != std::wstring::npos) return;
        std::wstring path = raw_source;
        const size_t hash_pos = path.find(L'#');
        if (hash_pos != std::wstring::npos) path.resize(hash_pos);
        if (path.empty()) return;
        const DWORD attrs = GetFileAttributesW(path.c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) return;
        handle = CreateFileW(
            path.c_str(),
            GENERIC_READ,
            FILE_SHARE_READ,
            nullptr,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            nullptr);
    }
    ~ScopedCliSourceReadLock() noexcept
    {
        if (handle != INVALID_HANDLE_VALUE) {
            CloseHandle(handle);
            handle = INVALID_HANDLE_VALUE;
        }
    }
    ScopedCliSourceReadLock(const ScopedCliSourceReadLock &) = delete;
    ScopedCliSourceReadLock &operator=(const ScopedCliSourceReadLock &) = delete;
};

std::wstring canonicalize_local_path_preserve_fragment(const std::wstring &raw)
{
    if (raw.empty() || raw.find(L"://") != std::wstring::npos) return raw;
    std::wstring path = raw;
    std::wstring fragment;
    const size_t hash_pos = raw.find(L'#');
    if (hash_pos != std::wstring::npos) {
        path = raw.substr(0, hash_pos);
        fragment = raw.substr(hash_pos);
    }
    if (path.empty()) return raw;
    HANDLE h = CreateFileW(
        path.c_str(),
        0,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) return raw;
    wchar_t buf[32768]{};
    const DWORD len = GetFinalPathNameByHandleW(h, buf, 32768, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    CloseHandle(h);
    if (len == 0 || len >= 32768) return raw;
    std::wstring out(buf, len);
    if (out.rfind(L"\\\\?\\UNC\\", 0) == 0) {
        out = L"\\\\" + out.substr(8);
    } else if (out.rfind(L"\\\\?\\", 0) == 0) {
        out.erase(0, 4);
    }
    return out + fragment;
}

bool is_plyfs_windows_service_running() noexcept
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (scm == nullptr) return false;
    SC_HANDLE svc = OpenServiceW(scm, L"PlyFS", SERVICE_QUERY_STATUS);
    bool running = false;
    if (svc != nullptr) {
        SERVICE_STATUS st{};
        if (QueryServiceStatus(svc, &st) && st.dwCurrentState == SERVICE_RUNNING) {
            running = true;
        }
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return running;
}

struct ActiveMountMetaEntry final {
    std::string mount_id;
    std::string request_key;
    uint32_t state = 0;
    std::string lifetime;
    std::string source;
    std::string mount_point;
};

std::vector<ActiveMountMetaEntry> load_active_mounts_meta()
{
    std::vector<ActiveMountMetaEntry> entries;
    fastfs::manager::ManagerRuntimePaths paths;
    if (!fastfs::manager::resolve_manager_runtime_paths(&paths, nullptr) ||
        paths.root.empty()) {
        return entries;
    }
    const std::wstring index_path = paths.root + L"\\active-mounts.v1.tsv";
    HANDLE h = CreateFileW(
        index_path.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) return entries;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0 || sz.QuadPart > 4 * 1024 * 1024) {
        CloseHandle(h);
        return entries;
    }
    std::string content(static_cast<size_t>(sz.QuadPart), '\0');
    DWORD got = 0;
    const BOOL ok = ReadFile(h, content.data(), static_cast<DWORD>(content.size()), &got, nullptr);
    CloseHandle(h);
    if (!ok || got != content.size()) return entries;

    size_t pos = 0;
    while (pos < content.size()) {
        size_t end = content.find('\n', pos);
        if (end == std::string::npos) end = content.size();
        std::string line = content.substr(pos, end - pos);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        pos = end + 1;
        if (line.empty() || line[0] == '#') continue;
        std::vector<std::string> cols;
        size_t cstart = 0;
        for (;;) {
            const size_t tab = line.find('\t', cstart);
            if (tab == std::string::npos) {
                cols.push_back(line.substr(cstart));
                break;
            }
            cols.push_back(line.substr(cstart, tab - cstart));
            cstart = tab + 1;
        }
        if (cols.size() < 6) continue;
        ActiveMountMetaEntry e;
        e.mount_id = cols[0];
        e.request_key = cols[1];
        e.state = static_cast<uint32_t>(std::strtoul(cols[2].c_str(), nullptr, 10));
        e.lifetime = cols[3];
        e.source = cols[4];
        e.mount_point = cols[5];
        entries.push_back(std::move(e));
    }
    return entries;
}

const ActiveMountMetaEntry *find_active_meta_by_id(
    const std::vector<ActiveMountMetaEntry> &entries,
    const std::string &mount_id_hex)
{
    for (const auto &e : entries) {
        if (e.mount_id == mount_id_hex) return &e;
    }
    return nullptr;
}

std::wstring normalize_match_path_lower(const std::wstring &raw)
{
    if (raw.empty()) return {};
    std::wstring p = canonicalize_local_path_preserve_fragment(raw);
    for (wchar_t &ch : p) {
        if (ch == L'/') ch = L'\\';
        ch = static_cast<wchar_t>(std::towlower(ch));
    }
    while (p.size() > 3 && p.back() == L'\\') p.pop_back();
    return p;
}

bool generate_random_operation_id(fastfs_runtime_id *out)
{
    if (out == nullptr) return false;
    fastfs_runtime_id_init(out);
    for (int attempt = 0; attempt < 8; ++attempt) {
        if (BCryptGenRandom(nullptr, out->bytes, sizeof(out->bytes),
                            BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 &&
            !fastfs_runtime_id_is_zero(out)) {
            return true;
        }
    }
    return false;
}

#ifdef PLYFS_CLI_BRAND
std::atomic<VfsFrontend *> g_direct_frontend{nullptr};

struct ScopedWinEnvVar {
    std::wstring name;
    bool had_prev = false;
    std::wstring prev_val;
    bool active = false;

    ScopedWinEnvVar() = default;
    ~ScopedWinEnvVar() {
        if (!active || name.empty()) return;
        SetEnvironmentVariableW(name.c_str(), had_prev ? prev_val.c_str() : nullptr);
    }
    void set(const wchar_t *var_name, const std::wstring &new_val) {
        if (!var_name || !*var_name) return;
        if (!active) {
            name = var_name;
            wchar_t buf[32768]{};
            SetLastError(ERROR_SUCCESS);
            const DWORD n = GetEnvironmentVariableW(name.c_str(), buf, 32768);
            had_prev = (n != 0 || GetLastError() != ERROR_ENVVAR_NOT_FOUND);
            if (had_prev && n < 32768) prev_val.assign(buf, n);
            active = true;
        }
        SetEnvironmentVariableW(name.c_str(), new_val.c_str());
    }
    ScopedWinEnvVar(const ScopedWinEnvVar &) = delete;
    ScopedWinEnvVar &operator=(const ScopedWinEnvVar &) = delete;
};

bool ensure_directory_recursive_cli_w(const std::wstring &dir) {
    if (dir.empty()) return false;
    std::wstring clean = dir;
    for (wchar_t &c : clean) {
        if (c == L'/') c = L'\\';
    }
    while (clean.size() > 3 && clean.back() == L'\\') clean.pop_back();
    DWORD attrs = GetFileAttributesW(clean.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES) return (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
    const size_t slash = clean.find_last_of(L'\\');
    if (slash != std::wstring::npos && slash > 0) {
        const std::wstring parent = clean.substr(0, slash);
        if (!(parent.size() == 2 && parent[1] == L':')) {
            if (!ensure_directory_recursive_cli_w(parent)) return false;
        }
    }
    if (CreateDirectoryW(clean.c_str(), nullptr)) return true;
    attrs = GetFileAttributesW(clean.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

std::atomic<HANDLE> g_direct_shutdown_done_event{nullptr};

BOOL WINAPI direct_mount_ctrl_handler(DWORD ctrl_type)
{
    if (ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT ||
        ctrl_type == CTRL_CLOSE_EVENT || ctrl_type == CTRL_LOGOFF_EVENT ||
        ctrl_type == CTRL_SHUTDOWN_EVENT) {
        VfsFrontend *fe = g_direct_frontend.load(std::memory_order_acquire);
        if (fe != nullptr) {
            fe->stop();
        }
        // On window close / logoff / shutdown, Windows terminates the process right after
        // the handler returns; wait briefly so frontend->run() finishes flushing upper writes.
        if (ctrl_type == CTRL_CLOSE_EVENT || ctrl_type == CTRL_LOGOFF_EVENT ||
            ctrl_type == CTRL_SHUTDOWN_EVENT) {
            HANDLE ev = g_direct_shutdown_done_event.load(std::memory_order_acquire);
            if (ev != nullptr) {
                WaitForSingleObject(ev, 4500);
            }
        }
        return TRUE;
    }
    return FALSE;
}

std::wstring normalize_compare_path_w(const std::wstring &raw) {
    std::wstring p = raw;
    for (wchar_t &ch : p) {
        if (ch == L'/') ch = L'\\';
        else if (ch >= L'A' && ch <= L'Z') ch = static_cast<wchar_t>(ch - L'A' + L'a');
    }
    while (p.size() > 3 && p.back() == L'\\') p.pop_back();
    return p;
}

bool is_same_or_nested_path_w(const std::wstring &parent_raw, const std::wstring &child_raw) {
    const std::wstring a = normalize_compare_path_w(parent_raw);
    const std::wstring b = normalize_compare_path_w(child_raw);
    if (a.empty() || b.empty()) return false;
    if (a == b) return true;
    if (b.size() > a.size() && b.compare(0, a.size(), a) == 0) {
        return a.back() == L'\\' || b[a.size()] == L'\\';
    }
    return false;
}

bool ends_with_slab_ext_w(const std::wstring &p) {
    if (p.size() < 5) return false;
    const std::wstring tail = p.substr(p.size() - 5);
    return _wcsicmp(tail.c_str(), L".slab") == 0;
}

class ScopedCowDirLock {
public:
    ScopedCowDirLock() = default;
    ~ScopedCowDirLock() { release(); }
    ScopedCowDirLock(const ScopedCowDirLock &) = delete;
    ScopedCowDirLock &operator=(const ScopedCowDirLock &) = delete;

    bool acquire(const std::wstring &cow_target, bool is_slab_file,
                 const std::wstring &source, const std::wstring &mount_point,
                 std::wstring *lock_path_out) {
        release();
        lock_path_ = is_slab_file ? (cow_target + L".lock")
                                  : (cow_target + L"\\.plyfs-cow.lock");
        if (lock_path_out) *lock_path_out = lock_path_;
        handle_ = CreateFileW(
            lock_path_.c_str(),
            GENERIC_WRITE,
            0, // Exclusive lock: prevents concurrent double-mount of the same --cow target
            nullptr,
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE,
            nullptr);
        if (handle_ == INVALID_HANDLE_VALUE) {
            handle_ = nullptr;
            return false;
        }
        std::string info = "pid=" + std::to_string(GetCurrentProcessId()) + "\n";
        DWORD written = 0;
        WriteFile(handle_, info.data(), static_cast<DWORD>(info.size()), &written, nullptr);
        (void)source;
        (void)mount_point;
        return true;
    }

    void release() {
        if (handle_ != nullptr) {
            CloseHandle(handle_);
            handle_ = nullptr;
        }
    }

private:
    HANDLE handle_ = nullptr;
    std::wstring lock_path_;
};

std::string wide_to_utf8_cli(const std::wstring &ws);

std::string json_escape_cli(const std::string &s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) out += ' ';
                else out.push_back(static_cast<char>(c));
                break;
        }
    }
    return out;
}

void append_unmount_history_entry_cli(const std::wstring &source,
                                      const std::wstring &mount_point,
                                      const std::wstring &cow_path,
                                      const std::string &upper_mode,
                                      const std::string &remount_cmd) {
    wchar_t local_app[MAX_PATH]{};
    DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", local_app, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return;
    std::wstring dir = std::wstring(local_app, n) + L"\\PlyFS";
    if (!ensure_directory_recursive_cli_w(dir)) return;
    const std::wstring log_path = dir + L"\\unmount-history.jsonl";

    SYSTEMTIME st{};
    GetSystemTime(&st);
    char ts[32]{};
    std::snprintf(ts, sizeof(ts), "%04u-%02u-%02uT%02u:%02u:%02uZ",
                  st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);

    const std::string line =
        "{\"ts\":\"" + std::string(ts) +
        "\",\"kind\":\"plyfs-cow\",\"source\":\"" + json_escape_cli(wide_to_utf8_cli(source)) +
        "\",\"mount_point\":\"" + json_escape_cli(wide_to_utf8_cli(mount_point)) +
        "\",\"cow_path\":\"" + json_escape_cli(wide_to_utf8_cli(cow_path)) +
        "\",\"upper_mode\":\"" + json_escape_cli(upper_mode) +
        "\",\"remount_cmd\":\"" + json_escape_cli(remount_cmd) + "\"}\n";

    HANDLE h = CreateFileW(log_path.c_str(), FILE_APPEND_DATA,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                           OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        WriteFile(h, line.data(), static_cast<DWORD>(line.size()), &written, nullptr);
        CloseHandle(h);
    }
}

bool probe_optional_driver_dll(const wchar_t *dll_name, bool check_winfsp_dirs);

bool is_fusewire_uri_w(const std::wstring &s) noexcept {
    if (s.size() < 11u) return false;
    static constexpr wchar_t kPrefix[] = L"fusewire://";
    for (size_t i = 0; i < 11u; ++i) {
        if (std::towlower(s[i]) != kPrefix[i]) return false;
    }
    return true;
}

std::wstring redact_fusewire_uri_w(const std::wstring &s) {
    const size_t q = s.find(L'?');
    if (q == std::wstring::npos) return s;
    std::wstring out = s;
    size_t pos = q + 1u;
    while (pos < out.size()) {
        size_t amp = out.find(L'&', pos);
        if (amp == std::wstring::npos) amp = out.size();
        const size_t eq = out.find(L'=', pos);
        if (eq != std::wstring::npos && eq < amp) {
            std::wstring key = out.substr(pos, eq - pos);
            for (auto &ch : key) ch = static_cast<wchar_t>(std::towlower(ch));
            if (key == L"token") {
                out.replace(eq + 1u, amp - (eq + 1u), L"***");
                amp = eq + 4u;
            }
        }
        pos = (amp < out.size()) ? (amp + 1u) : out.size();
    }
    return out;
}

#ifdef PLYFS_CLI_BRAND
std::string wide_to_utf8_cli(const std::wstring &ws) {
    if (ws.empty()) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()),
                                      nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()),
                        out.data(), n, nullptr, nullptr);
    return out;
}

void ensure_fusewire_backend_registered() {
    static std::once_flag once;
    std::call_once(once, []() {
        BackendDescriptor desc;
        desc.name = "fusewire";
        desc.capabilities = BACKEND_CAP_READONLY | BACKEND_CAP_WRITABLE;
        desc.probe_tier = ProbeTier::Transport;
        desc.creator = [](const std::wstring &uri_w) -> std::unique_ptr<Backend> {
            const std::string uri_u8 = wide_to_utf8_cli(uri_w);
            std::string err;
            auto fs = plyfs_fuse_wire::open_fuse_wire_fs(uri_u8, /*read_only=*/false, &err);
            if (!fs) {
                std::fprintf(stderr, plyfs_cli::is_zh() ? "%s: fusewire:// 连接失败: %s\n" : "%s: fusewire:// connection failed: %s\n",
                             kCliName, err.empty() ? "unknown error" : err.c_str());
                return nullptr;
            }
            return std::make_unique<plyfs::PosixBackendAdapter>(std::move(fs));
        };
        vfsbridge_register_backend_desc(desc);
    });
}
#endif

int run_direct_mount_inprocess(const std::wstring &source,
                               const std::wstring &mount_point,
                               FormatProbeOptions probe_options,
                               bool readonly_mode,
                               FrontendType explicit_frontend = FrontendType::Auto,
                               const std::string &custom_frontend_name = {},
                               const std::wstring &cow_dir = {},
                               const std::string &cow_upper_mode = {})
{
    const bool is_sftp = sftp_backend::is_sftp_uri_w(source);
    const bool is_fusewire = is_fusewire_uri_w(source);
    const bool has_cow = !cow_dir.empty();
    const bool is_drive_mp = plyfs_cli::is_windows_drive_mount_point_w(mount_point);
    const bool explicit_custom_frontend = !custom_frontend_name.empty();
    std::string effective_custom_frontend = custom_frontend_name;
    if (effective_custom_frontend.empty() && explicit_frontend == FrontendType::Auto) {
        effective_custom_frontend = fastfs::worker::resolve_configured_external_frontend_name();
    }
    bool use_custom_frontend = !effective_custom_frontend.empty();

    FrontendType requested_type = explicit_frontend;
    if (!use_custom_frontend && requested_type == FrontendType::Auto && !is_drive_mp &&
        readonly_mode && !has_cow) {
        const uint32_t cfg_fe =
            fastfs::worker::resolve_configured_default_frontend_id(true);
        if (cfg_fe == FASTFS_FRONTEND_DOKAN) requested_type = FrontendType::Dokan;
        else if (cfg_fe == FASTFS_FRONTEND_PROJFS) requested_type = FrontendType::ProjFs;
        else if (cfg_fe == FASTFS_FRONTEND_WINFSP) requested_type = FrontendType::WinFsp;
        else if (cfg_fe == FASTFS_FRONTEND_SMB) requested_type = FrontendType::Smb;
    }

    if ((!readonly_mode || has_cow) && requested_type != FrontendType::Auto &&
        (vfsbridge_frontend_capabilities(requested_type) & FRONTEND_CAP_WRITABLE_OVERLAY) == 0) {
        std::fprintf(stderr,
                     plyfs_cli::is_zh()
                         ? "%s: 所选前端不支持 %s 可写叠加层能力，请切换到支持可写叠加层的前端插件\n"
                         : "%s: selected frontend does not advertise writable overlay capability for %s; choose a writable-capable frontend plugin\n",
                     kCliName,
                     plyfs_cli::is_zh()
                         ? (has_cow ? "--cow 写时复制叠层" : "--rw 可写挂载")
                         : (has_cow ? "--cow overlay" : "--rw writable mount"));
        return static_cast<int>(ExitCode::SourceRejected);
    }

    const bool cow_is_slab_file = has_cow && ends_with_slab_ext_w(cow_dir);
    std::string effective_cow_upper = cow_upper_mode;
    if (effective_cow_upper.empty() || effective_cow_upper == "auto") {
        effective_cow_upper = cow_is_slab_file ? "slab" : "local";
    } else if (effective_cow_upper == "dir" || effective_cow_upper == "ntfs" ||
               effective_cow_upper == "posix" || effective_cow_upper == "disk") {
        effective_cow_upper = "local";
    }
    const bool cow_use_slab = has_cow && (effective_cow_upper == "slab");
    if (has_cow) {
        const bool is_local_source = !is_sftp && !is_fusewire &&
            !unionfs_backends::is_remote_network_url(source);
        if (is_same_or_nested_path_w(cow_dir, mount_point) ||
            is_same_or_nested_path_w(mount_point, cow_dir)) {
            std::fprintf(stderr,
                         plyfs_cli::is_zh() ? "%s: --cow 路径与挂载点不可相同或互相包含（防递归挂载）: cow=%ls mount=%ls\n" : "%s: --cow path and mountpoint must not overlap (prevents recursive mount): cow=%ls mount=%ls\n",
                         kCliName, cow_dir.c_str(), mount_point.c_str());
            return static_cast<int>(ExitCode::SourceRejected);
        }
        if (is_local_source &&
            (is_same_or_nested_path_w(source, cow_dir) ||
             is_same_or_nested_path_w(cow_dir, source) ||
             is_same_or_nested_path_w(source, mount_point))) {
            std::fprintf(stderr,
                         plyfs_cli::is_zh() ? "%s: --cow / 挂载点不可与源目录相同或嵌套（防递归写入死循环）\n" : "%s: --cow or mountpoint must not overlap with source directory (prevents recursive loop)\n",
                         kCliName);
            return static_cast<int>(ExitCode::SourceRejected);
        }
        if (cow_is_slab_file) {
            const size_t slash = cow_dir.find_last_of(L"\\/");
            if (slash != std::wstring::npos && slash > 0) {
                const std::wstring parent = cow_dir.substr(0, slash);
                if (!(parent.size() == 2 && parent[1] == L':') &&
                    !ensure_directory_recursive_cli_w(parent)) {
                    std::fprintf(stderr, plyfs_cli::is_zh() ? "%s: 无法创建 --cow 父目录: %ls\n" : "%s: failed to create --cow parent directory: %ls\n", kCliName, parent.c_str());
                    return static_cast<int>(ExitCode::SourceRejected);
                }
            }
        } else if (!ensure_directory_recursive_cli_w(cow_dir)) {
            std::fprintf(stderr, plyfs_cli::is_zh() ? "%s: 无法创建 --cow 目录: %ls\n" : "%s: failed to create --cow directory: %ls\n", kCliName, cow_dir.c_str());
            return static_cast<int>(ExitCode::SourceRejected);
        }
    }
    ScopedCowDirLock cow_dir_lock;
    if (has_cow) {
        std::wstring lock_path;
        if (!cow_dir_lock.acquire(cow_dir, cow_is_slab_file, source, mount_point, &lock_path)) {
            std::fprintf(stderr,
                         plyfs_cli::is_zh() ? "%s: --cow 目标已被另一挂载实例占用（排他锁 %ls 冲突），禁止双挂踩脏\n" : "%s: --cow target is already in use by another mount (exclusive lock %ls conflict)\n",
                         kCliName, lock_path.c_str());
            return static_cast<int>(ExitCode::SourceRejected);
        }
    }

    probe_options.want_writable = !readonly_mode && !has_cow;
    if (probe_options.want_writable && !is_sftp) {
        std::fprintf(stderr,
                     plyfs_cli::is_zh()
                         ? "%s: 提示: 直接 --rw 会原地修改目标镜像/归档（实验性，无 PLYSLAB3 校验与离线抢救兜底）；重要数据建议先备份或改用 --cow <delta.slab>。\n"
                         : "%s: Notice: direct --rw modifies the target in place (experimental; no PLYSLAB3 ECC or offline salvage). For important data, back up first or use --cow <delta.slab>.\n",
                     kCliName);
    }
    probe_options.prefer_host_directory = has_cow;
    if (requested_type != FrontendType::Auto) {
        probe_options.is_projfs =
            (vfsbridge_frontend_capabilities(requested_type) &
             FRONTEND_CAP_PREOPENED_READONLY_LOWER) != 0;
    } else if (!readonly_mode || has_cow) {
        probe_options.is_projfs = false;
    } else {
#if defined(UNIONFS_PACKAGE_MIT_ONLY)
        probe_options.is_projfs = true;
#else
        probe_options.is_projfs = false;
#endif
    }
    BackendPlan plan;
    std::string probe_error;
    bool probed_ok = false;
    if (is_fusewire) {
        probed_ok = true;
        plan.backend_name = "fusewire";
        plan.capabilities = BACKEND_CAP_READONLY | BACKEND_CAP_WRITABLE;
        plan.effective_source_path = source;
        ensure_fusewire_backend_registered();
    } else {
        probed_ok = fastfs_resolve_backend_ex(source, probe_options, &plan, &probe_error);
        if (!probed_ok && !use_custom_frontend) {
            std::fprintf(stderr, plyfs_cli::is_zh() ? "%s: mount --direct 探测失败: %s\n" : "%s: mount --direct probe failed: %s\n",
                         kCliName, probe_error.c_str());
            return static_cast<int>(ExitCode::SourceRejected);
        }
    }

    const std::wstring plugin_dir = probe_options.plugins_dir.empty()
        ? fastfs::runtime::PluginLoader::executable_plugin_directory()
        : probe_options.plugins_dir;
    if (plugin_dir.empty()) {
        std::fprintf(stderr, plyfs_cli::is_zh() ? "%s: mount --direct 无法定位 plugins 目录\n" : "%s: mount --direct could not locate plugins directory\n", kCliName);
        return static_cast<int>(ExitCode::ManagerRejected);
    }

    fastfs::runtime::PluginLoader loader(plugin_dir);
    if (probed_ok) {
        const wchar_t *backend_plugin = !plan.plugin_dll.empty()
            ? plan.plugin_dll.c_str()
            : vfsbridge_backend_plugin_name(plan.backend);
        if (backend_plugin != nullptr && backend_plugin[0] != L'\0') {
            fastfs::runtime::PluginLoadResult load_res{};
            std::string load_err;
            if (!loader.load_fixed(backend_plugin, false, &load_res, &load_err)) {
                std::fprintf(stderr, plyfs_cli::is_zh() ? "%s: mount --direct 后端插件加载失败 (%ls): %s\n" : "%s: mount --direct failed to load backend plugin (%ls): %s\n",
                             kCliName, backend_plugin, load_err.c_str());
                const std::string hint = fastfs::cli::format_gpl_plugin_hint_w(
                    backend_plugin, plyfs_cli::detect_zh_ui());
                if (!hint.empty()) std::fputs(hint.c_str(), stderr);
                return static_cast<int>(ExitCode::ManagerRejected);
            }
        }
    }

    auto load_frontend_plugin = [&](const wchar_t *dll_name, bool allow_missing) -> bool {
        if (!fastfs::runtime::PluginLoader::is_allowed_name(dll_name)) return false;
        fastfs::runtime::PluginLoadResult load_res{};
        std::string load_err;
        if (!loader.load_fixed(dll_name, allow_missing, &load_res, &load_err)) {
            std::fprintf(stderr, plyfs_cli::is_zh() ? "%s: mount --direct 前端插件加载失败 (%ls): %s\n" : "%s: mount --direct failed to load frontend plugin (%ls): %s\n",
                         kCliName, dll_name, load_err.c_str());
            const std::string hint = fastfs::cli::format_gpl_plugin_hint_w(
                dll_name, plyfs_cli::detect_zh_ui());
            if (!hint.empty()) std::fputs(hint.c_str(), stderr);
            return false;
        }
        return load_res != fastfs::runtime::PluginLoadResult::Missing;
    };

    if (use_custom_frontend) {
        std::wstring plugin_dll(effective_custom_frontend.begin(), effective_custom_frontend.end());
        plugin_dll += L"-frontend.dll";
        fastfs::runtime::PluginLoadResult load_res{};
        std::string load_err;
        const bool loaded_ok = loader.load_fixed(
            plugin_dll.c_str(), !explicit_custom_frontend, &load_res, &load_err);
        const bool available_ok = loaded_ok &&
            load_res != fastfs::runtime::PluginLoadResult::Missing &&
            vfsbridge_frontend_name_available(effective_custom_frontend.c_str());
        if (!available_ok) {
            const bool zh_ui = plyfs_cli::detect_zh_ui();
            const std::string reason = !loaded_ok
                ? load_err
                : (load_res == fastfs::runtime::PluginLoadResult::Missing
                       ? (zh_ui ? "插件文件不存在" : "plugin file not found")
                       : (zh_ui ? "插件未注册对应前端" : "plugin did not register frontend"));
            if (explicit_custom_frontend) {
                std::fprintf(stderr, plyfs_cli::is_zh() ? "%s: mount --direct 外部前端插件加载失败 (%ls): %s\n" : "%s: mount --direct failed to load external frontend plugin (%ls): %s\n",
                             kCliName, plugin_dll.c_str(), reason.c_str());
                return static_cast<int>(ExitCode::ManagerRejected);
            }
            std::fprintf(
                stderr,
                zh_ui
                    ? "%s: 警告: 配置的默认外部前端 '%s' (%ls) 当前不可用（%s），将自动回退到内置前端（可运行 'plyfs config set default_frontend auto' 消除此提示）\n"
                    : "%s: warning: configured default external frontend '%s' (%ls) is unavailable (%s); falling back to built-in frontend (run 'plyfs config set default_frontend auto' to silence)\n",
                kCliName, effective_custom_frontend.c_str(), plugin_dll.c_str(), reason.c_str());
            use_custom_frontend = false;
            effective_custom_frontend.clear();
            if (!probed_ok) {
                std::fprintf(stderr, plyfs_cli::is_zh() ? "%s: mount --direct 探测失败: %s\n" : "%s: mount --direct probe failed: %s\n",
                             kCliName, probe_error.c_str());
                return static_cast<int>(ExitCode::SourceRejected);
            }
        }
    }

    if (!use_custom_frontend) {
    if (requested_type == FrontendType::Dokan) {
        if (!load_frontend_plugin(L"dokany-frontend.dll", false)) {
            return static_cast<int>(ExitCode::ManagerRejected);
        }
    } else if (requested_type == FrontendType::ProjFs) {
        if (!load_frontend_plugin(L"projfs-frontend.dll", false)) {
            return static_cast<int>(ExitCode::ManagerRejected);
        }
    } else if (requested_type == FrontendType::WinFsp) {
        if (!load_frontend_plugin(L"winfsp-frontend.dll", false)) {
            return static_cast<int>(ExitCode::ManagerRejected);
        }
    } else if (requested_type == FrontendType::Smb) {
        if (!load_frontend_plugin(L"smb-frontend.dll", false)) {
            return static_cast<int>(ExitCode::ManagerRejected);
        }
    } else {
        // 被动插件发现 + 能力契约选择：扫描 plugins/*-frontend.dll，
        // 所有允许加载的前端插件自注册其 FrontendDescriptor，再由 vfsbridge_select_frontend
        // 按能力契约（可写/盘符/优先级）自动选取，不再硬编码驱动名查找链。
        auto discover_frontend_plugins = [&]() {
            DWORD prev_err_mode = 0;
            SetThreadErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX, &prev_err_mode);
            WIN32_FIND_DATAW fd{};
            std::wstring pattern = plugin_dir + L"\\*-frontend.dll";
            HANDLE hfind = FindFirstFileW(pattern.c_str(), &fd);
            if (hfind != INVALID_HANDLE_VALUE) {
                do {
                    if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) continue;
                    if (!fastfs::runtime::PluginLoader::is_allowed_name(fd.cFileName)) continue;
                    fastfs::runtime::PluginLoadResult lr{};
                    std::string le;
                    (void)loader.load_fixed(fd.cFileName, true, &lr, &le);
                } while (FindNextFileW(hfind, &fd));
                FindClose(hfind);
            }
            SetThreadErrorMode(prev_err_mode, nullptr);
        };
        discover_frontend_plugins();

        if (!readonly_mode || has_cow) {
            const FrontendType chosen = vfsbridge_select_frontend(
                FRONTEND_CAP_WRITABLE_OVERLAY, FRONTEND_CAP_NONE);
            if (chosen == FrontendType::Auto) {
#if defined(UNIONFS_PACKAGE_MIT_ONLY)
                const bool is_mit_only = true;
#else
                const bool is_mit_only = false;
#endif
                const std::string hint = fastfs::cli::format_writable_frontend_missing_hint(
                    has_cow, is_mit_only, plyfs_cli::detect_zh_ui());
                std::fprintf(stderr, "%s: %s", kCliName, hint.c_str());
                return static_cast<int>(ExitCode::ManagerRejected);
            }
            requested_type = chosen;
        } else if (is_drive_mp) {
            FrontendType chosen = vfsbridge_select_frontend(
                FRONTEND_CAP_DRIVE_LETTER, FRONTEND_CAP_NONE);
            if (chosen == FrontendType::Auto) {
                chosen = vfsbridge_select_frontend(FRONTEND_CAP_NONE, FRONTEND_CAP_NONE);
            }
            if (chosen == FrontendType::Auto) {
                std::fprintf(stderr,
                             plyfs_cli::is_zh()
                                 ? "%s: 盘符挂载 (%ls) 未找到可用前端插件\n"
                                 : "%s: drive-letter mount (%ls) found no available frontend plugin\n",
                             kCliName, mount_point.c_str());
                return static_cast<int>(ExitCode::ManagerRejected);
            }
            requested_type = chosen;
        } else {
            const FrontendType chosen = vfsbridge_select_frontend(
                FRONTEND_CAP_NONE, FRONTEND_CAP_NONE);
            if (chosen != FrontendType::Auto) {
                requested_type = chosen;
            }
        }
    }
    }

    if ((is_sftp || is_fusewire) && !is_drive_mp &&
        GetFileAttributesW(mount_point.c_str()) == INVALID_FILE_ATTRIBUTES) {
        CreateDirectoryW(mount_point.c_str(), nullptr);
    }

    std::wstring effective_spec = !plan.effective_source_path.empty()
        ? plan.effective_source_path
        : source;
    if (is_fusewire && (readonly_mode || has_cow)) {
        if (effective_spec.find(L"ro=") == std::wstring::npos) {
            effective_spec += (effective_spec.find(L'?') == std::wstring::npos) ? L"?ro=1" : L"&ro=1";
        }
    }
    // 当已完成探测并由 cfg.lower_backend_name / upper_backend_name 传递后端名时，
    // 不得再向 effective_spec 拼接 #backend= 后缀（否则本地目录后端如 NtfsBackend 会把
    // "C:\dir#backend=ntfs" 当作字面目录路径而挂载为空目录）。
    if ((!probed_ok || plan.backend_name.empty()) &&
        !probe_options.backend_override.empty() &&
        effective_spec.find(L"#backend=") == std::wstring::npos) {
        effective_spec += L"#backend=";
        effective_spec.append(probe_options.backend_override.begin(),
                              probe_options.backend_override.end());
    }
    for (const auto &kv : probe_options.options) {
        std::wstring opt_token = L"#opt=";
        opt_token.append(kv.first.begin(), kv.first.end());
        opt_token.push_back(L'=');
        std::wstring wval;
        int wlen = MultiByteToWideChar(CP_UTF8, 0, kv.second.data(),
                                       static_cast<int>(kv.second.size()), nullptr, 0);
        if (wlen > 0) {
            wval.resize(static_cast<size_t>(wlen));
            MultiByteToWideChar(CP_UTF8, 0, kv.second.data(),
                                static_cast<int>(kv.second.size()), &wval[0], wlen);
        } else {
            wval.assign(kv.second.begin(), kv.second.end());
        }
        opt_token += wval;
        if (effective_spec.find(opt_token) == std::wstring::npos) {
            effective_spec += opt_token;
        }
    }

    FrontendConfig cfg;
    cfg.mount_point = mount_point;
    const bool single_layer_rw =
        !has_cow &&
        !readonly_mode &&
        (plan.capabilities & BACKEND_CAP_WRITABLE) != 0 &&
        !plan.backend_name.empty() &&
        plan.backend_name != "ntfs";
    if (has_cow) {
        // 写时复制叠层：lower 只读，upper 读写落入 --cow 目录或 PLYSLAB3 单文件
        cfg.upper_path = cow_dir;
        if (cow_use_slab) {
            cfg.upper_backend_name = "slab";
        }
        cfg.lower_path = effective_spec;
        if (probed_ok && !plan.backend_name.empty()) {
            cfg.lower_backend_name = plan.backend_name;
        }
        cfg.mount_flags = FASTFS_MOUNT_FLAG_COPY_ON_WRITE;
    } else if (single_layer_rw) {
        // 单层可写后端（如 sftp / ext2 / exfat / fat）：直接挂到 upper_backend
        cfg.single_layer_writable = true;
        cfg.upper_backend_name = plan.backend_name;
        cfg.upper_path = effective_spec;
        cfg.lower_path.clear();
    } else if (!readonly_mode) {
        // 本地目录直挂可写叠层
        cfg.upper_path = mount_point;
        cfg.lower_path = effective_spec;
        if (probed_ok && !plan.backend_name.empty()) {
            cfg.lower_backend_name = plan.backend_name;
        }
    } else {
        // 只读模式留空 upper_path（Dokan 走零盘写入 NullReadOnlyUpperBackend，
        // ProjFS 亦要求只读模式 upper_path 为空）
        if (is_fusewire && requested_type == FrontendType::ProjFs) {
            std::string fw_err;
            auto fs = plyfs_fuse_wire::open_fuse_wire_fs(
                wide_to_utf8_cli(effective_spec), /*read_only=*/true, &fw_err);
            if (!fs) {
                std::fprintf(stderr, plyfs_cli::is_zh() ? "%s: fusewire:// 连接失败: %s\n" : "%s: fusewire:// connection failed: %s\n",
                             kCliName, fw_err.empty() ? "unknown error" : fw_err.c_str());
                return static_cast<int>(ExitCode::SourceRejected);
            }
            cfg.preopened_readonly_lower = std::shared_ptr<Backend>(
                std::make_unique<plyfs::PosixBackendAdapter>(std::move(fs)));
        } else {
            cfg.lower_path = effective_spec;
            if (probed_ok && !plan.backend_name.empty()) {
                cfg.lower_backend_name = plan.backend_name;
            }
        }
        cfg.mount_flags |= FASTFS_MOUNT_FLAG_READ_ONLY;
    }

    ScopedCliSourceReadLock direct_source_lock((readonly_mode || has_cow) ? effective_spec : std::wstring());
    std::string bridge_err;
    auto frontend = use_custom_frontend
        ? create_vfsbridge_by_name(effective_custom_frontend.c_str(), cfg, &bridge_err)
        : create_vfsbridge(requested_type, cfg, &bridge_err);
    if (!frontend) {
        std::fprintf(stderr, plyfs_cli::is_zh() ? "%s: mount --direct 创建前端失败: %s\n" : "%s: mount --direct failed to create frontend: %s\n",
                     kCliName, bridge_err.c_str());
        if (requested_type == FrontendType::ProjFs) {
            const auto pf = fastfs::security::probe_projfs_environment();
            if (!pf.ready()) {
                std::fprintf(stderr, "%s\n",
                             fastfs::security::format_projfs_remediation_hint(
                                 pf, plyfs_cli::is_zh()).c_str());
            }
        }
        return static_cast<int>(ExitCode::ManagerRejected);
    }
    const std::wstring display_source = is_sftp
        ? sftp_backend::redact_sftp_spec_w(source)
        : (is_fusewire ? redact_fusewire_uri_w(source) : source);
    std::fprintf(stdout, "%s: mounting source=%ls mount=%ls frontend=%s (direct, press Ctrl+C to unmount)\n",
                 kCliName, display_source.c_str(), mount_point.c_str(), frontend->name());
    std::fflush(stdout);
    std::fflush(stdout);
    if (frontend->mount() != 0) {
        std::fprintf(stderr, plyfs_cli::is_zh() ? "%s: mount --direct 挂载失败: %s\n" : "%s: mount --direct mount failed: %s\n",
                     kCliName, frontend->last_error().c_str());
        if (requested_type == FrontendType::ProjFs) {
            const auto pf = fastfs::security::probe_projfs_environment();
            if (!pf.ready()) {
                std::fprintf(stderr, "%s\n",
                             fastfs::security::format_projfs_remediation_hint(
                                 pf, plyfs_cli::is_zh()).c_str());
            }
        }
        return static_cast<int>(ExitCode::ManagerRejected);
    }
    HANDLE shutdown_done_ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    g_direct_shutdown_done_event.store(shutdown_done_ev, std::memory_order_release);
    g_direct_frontend.store(frontend.get(), std::memory_order_release);
    SetConsoleCtrlHandler(direct_mount_ctrl_handler, TRUE);
    const int rc = frontend->run();
    if (rc != 0 && !frontend->last_error().empty()) {
        std::fprintf(stderr, plyfs_cli::is_zh() ? "%s: mount --direct 运行失败: %s\n" : "%s: mount --direct runtime error: %s\n",
                     kCliName, frontend->last_error().c_str());
    }
    frontend->unmount();
    frontend.reset();
    if (has_cow) {
        std::string remount_cmd = std::string(kCliName) + " mount -d \"" +
            wide_to_utf8_cli(display_source) + "\" \"" + wide_to_utf8_cli(mount_point) +
            "\" --cow \"" + wide_to_utf8_cli(cow_dir) + "\"";
        if (cow_use_slab && !cow_is_slab_file) {
            remount_cmd += " --cow-upper slab";
        }
        append_unmount_history_entry_cli(display_source, mount_point, cow_dir,
                                         effective_cow_upper, remount_cmd);
        std::fprintf(stdout,
                     "%s: unmounted cleanly. Your CoW changes (%s) are safely preserved at: %ls\n"
                     "%s: to remount: %s\n",
                     kCliName, effective_cow_upper.c_str(), cow_dir.c_str(),
                     kCliName, remount_cmd.c_str());
        std::fflush(stdout);
    }
    cow_dir_lock.release();
    if (shutdown_done_ev != nullptr) {
        SetEvent(shutdown_done_ev);
    }
    SetConsoleCtrlHandler(direct_mount_ctrl_handler, FALSE);
    g_direct_frontend.store(nullptr, std::memory_order_release);
    g_direct_shutdown_done_event.store(nullptr, std::memory_order_release);
    if (shutdown_done_ev != nullptr) {
        CloseHandle(shutdown_done_ev);
    }
    return rc == 0 ? static_cast<int>(ExitCode::Ok) : static_cast<int>(ExitCode::ManagerRejected);
}
#endif

// 只用于受控测试，产品默认空；所有 Manager 命令共用同一已启动实例。
std::wstring g_test_manager_namespace;

bool read_environment(const wchar_t *name, std::wstring *value, bool *present)
{
    wchar_t buffer[32768]{};
    SetLastError(ERROR_SUCCESS);
    const DWORD size = GetEnvironmentVariableW(name, buffer, 32768);
    *present = size != 0 || GetLastError() != ERROR_ENVVAR_NOT_FOUND;
    if (size >= 32768) return false;
    value->assign(buffer, size);
    return true;
}

bool configure_test_manager_namespace()
{
    bool present = false;
    if (!read_environment(L"FASTFS_MANAGER_TEST_NAMESPACE", &g_test_manager_namespace,
                          &present)) return false;
    if (!present) return true;
    if (g_test_manager_namespace.empty() ||
        !fastfs::manager::manager_instance_namespace_suffix_is_valid(
            g_test_manager_namespace)) return false;
    std::wstring root;
    if (!read_environment(L"FASTFS_MANAGER_RUNTIME_ROOT", &root, &present) || !present ||
        root.size() < 3 ||
        !((root[0] >= L'A' && root[0] <= L'Z') || (root[0] >= L'a' && root[0] <= L'z')) ||
        root[1] != L':' || (root[2] != L'\\' && root[2] != L'/')) return false;
    // 测试根只接受普通 drive-absolute 路径，拒绝 device/UNC、NUL、通配符和控制字符。
    for (wchar_t ch : root)
        if (ch < 0x20 || ch == L'*' || ch == L'?' || ch == L'"') return false;
    return true;
}

const char *mount_state_name(uint32_t state)
{
    switch (state) {
    case FASTFS_MOUNT_STATE_CREATED: return "created";
    case FASTFS_MOUNT_STATE_STARTING: return "starting";
    case FASTFS_MOUNT_STATE_READY: return "ready";
    case FASTFS_MOUNT_STATE_DRAINING: return "draining";
    case FASTFS_MOUNT_STATE_STOPPED: return "stopped";
    case FASTFS_MOUNT_STATE_FAILED: return "failed";
    }
    return "unknown";
}

const char *run_state_name(uint32_t state)
{
    switch (state) {
    case FASTFS_MANAGER_RUN_STATE_STARTING: return "starting";
    case FASTFS_MANAGER_RUN_STATE_RUNNING: return "running";
    case FASTFS_MANAGER_RUN_STATE_STOPPED: return "stopped";
    case FASTFS_MANAGER_RUN_STATE_FAILED: return "failed";
    }
    return "unknown";
}

const char *operation_state_name(uint32_t state)
{
    switch (state) {
    case FASTFS_MANAGER_OPERATION_ACCEPTED: return "accepted";
    case FASTFS_MANAGER_OPERATION_IN_PROGRESS: return "in_progress";
    case FASTFS_MANAGER_OPERATION_READY: return "ready";
    case FASTFS_MANAGER_OPERATION_RECOVERY_PENDING: return "recovery_pending";
    case FASTFS_MANAGER_OPERATION_CANCELLED: return "cancelled";
    case FASTFS_MANAGER_OPERATION_REMOVING: return "removing";
    case FASTFS_MANAGER_OPERATION_REMOVED: return "removed";
    }
    return "unknown";
}

std::string runtime_id_hex(const fastfs_runtime_id &value)
{
    static constexpr char hex[] = "0123456789abcdef";
    std::string result;
    result.reserve(sizeof(value.bytes) * 2);
    for (uint8_t byte : value.bytes) {
        result.push_back(hex[(byte >> 4) & 0x0f]);
        result.push_back(hex[byte & 0x0f]);
    }
    return result;
}

int hex_digit(wchar_t value)
{
    if (value >= L'0' && value <= L'9') return static_cast<int>(value - L'0');
    if (value >= L'a' && value <= L'f') {
        return static_cast<int>(value - L'a') + 10;
    }
    if (value >= L'A' && value <= L'F') {
        return static_cast<int>(value - L'A') + 10;
    }
    return -1;
}

bool parse_mount_id(const std::wstring &text, fastfs_mount_id *mount_id)
{
    if (mount_id == nullptr || text.size() != sizeof(mount_id->bytes) * 2) {
        return false;
    }
    fastfs_runtime_id_init(mount_id);
    for (size_t index = 0; index != sizeof(mount_id->bytes); ++index) {
        const int high = hex_digit(text[index * 2]);
        const int low = hex_digit(text[index * 2 + 1]);
        if (high < 0 || low < 0) return false;
        mount_id->bytes[index] = static_cast<uint8_t>((high << 4) | low);
    }
    return fastfs_runtime_id_is_valid(mount_id) &&
           !fastfs_runtime_id_is_zero(mount_id);
}

const char *observation_name(uint32_t observation)
{
    switch (observation) {
    case FASTFS_MANAGER_MOUNT_OBSERVATION_UNTRUSTED: return "untrusted";
    case FASTFS_MANAGER_MOUNT_OBSERVATION_RUNNING: return "running";
    case FASTFS_MANAGER_MOUNT_OBSERVATION_DEAD: return "dead";
    case FASTFS_MANAGER_MOUNT_OBSERVATION_TERMINAL: return "terminal";
    case FASTFS_MANAGER_MOUNT_OBSERVATION_ORPHANED: return "orphaned";
    }
    return "unknown";
}

std::string optional_runtime_id_hex(uint32_t valid,
                                    const fastfs_runtime_id &value)
{
    if (valid == 0) return {};
    return runtime_id_hex(value);
}

const char *backend_name(BackendType backend)
{
    switch (backend) {
    case BackendType::Ntfs: return "ntfs";
    case BackendType::Dwarfs: return "dwarfs";
    case BackendType::Archive: return "archive";
    case BackendType::SquashFS: return "squashfs";
    case BackendType::GitFs: return "gitfs";
    }
    return "unknown";
}

const char *confidence_name(FormatProbeConfidence confidence)
{
    switch (confidence) {
    case FormatProbeConfidence::Directory: return "directory";
    case FormatProbeConfidence::Signature: return "signature";
    case FormatProbeConfidence::ExtensionHint: return "extension_hint";
    case FormatProbeConfidence::Explicit: return "explicit";
    }
    return "unknown";
}

bool ascii_wide_to_lower_string(const std::wstring &value, std::string *out)
{
    out->clear();
    out->reserve(value.size());
    for (wchar_t ch : value) {
        if (ch < 0x20 || ch > 0x7e) return false;
        out->push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(ch))));
    }
    return !out->empty();
}

bool parse_opt_kv(const std::wstring &arg,
                  std::pair<std::string, std::string> *out)
{
    std::string utf8;
    if (![&]() -> bool {
            if (arg.empty()) return false;
            const int n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
                                              arg.data(), static_cast<int>(arg.size()),
                                              nullptr, 0, nullptr, nullptr);
            if (n <= 0) return false;
            utf8.assign(static_cast<size_t>(n), '\0');
            return WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
                                       arg.data(), static_cast<int>(arg.size()),
                                       utf8.data(), n, nullptr, nullptr) == n;
        }()) {
        return false;
    }
    const size_t eq = utf8.find('=');
    if (eq == std::string::npos || eq == 0 || eq + 1 >= utf8.size()) return false;
    std::string key = utf8.substr(0, eq);
    for (char &ch : key) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    *out = {key, utf8.substr(eq + 1)};
    return true;
}

std::string caps_to_json_array(uint32_t caps)
{
    std::vector<const char *> items;
    if ((caps & BACKEND_CAP_READONLY) != 0) items.push_back("readonly");
    if ((caps & BACKEND_CAP_WRITABLE) != 0) items.push_back("writable");
    if ((caps & BACKEND_CAP_BLOCK_CONTAINER) != 0) items.push_back("block_container");
    if ((caps & BACKEND_CAP_REMOTE_HTTP) != 0) items.push_back("remote_http");
    if ((caps & BACKEND_CAP_SHELL_VISIBLE) != 0) items.push_back("shell_visible");
    std::string json = "[";
    for (size_t i = 0; i < items.size(); ++i) {
        if (i > 0) json.push_back(',');
        json.push_back('"');
        json += items[i];
        json.push_back('"');
    }
    json.push_back(']');
    return json;
}

bool to_utf8(const std::wstring &value, std::string *output)
{
    if (output == nullptr || value.size() > static_cast<size_t>(INT_MAX)) {
        return false;
    }
    if (value.empty()) {
        output->clear();
        return true;
    }
    const int source_length = static_cast<int>(value.size());
    const int byte_count = WideCharToMultiByte(CP_UTF8,
                                               WC_ERR_INVALID_CHARS,
                                               value.data(),
                                               source_length,
                                               nullptr,
                                               0,
                                               nullptr,
                                               nullptr);
    if (byte_count <= 0) return false;
    output->assign(static_cast<size_t>(byte_count), '\0');
    return WideCharToMultiByte(CP_UTF8,
                               WC_ERR_INVALID_CHARS,
                               value.data(),
                               source_length,
                               output->data(),
                               byte_count,
                               nullptr,
                               nullptr) == byte_count;
}

std::string json_escape(const std::string &value)
{
    std::string escaped;
    escaped.reserve(value.size() + 8);
    static constexpr char hex[] = "0123456789abcdef";
    for (unsigned char byte : value) {
        switch (byte) {
        case '"': escaped += "\\\""; break;
        case '\\': escaped += "\\\\"; break;
        case '\b': escaped += "\\b"; break;
        case '\f': escaped += "\\f"; break;
        case '\n': escaped += "\\n"; break;
        case '\r': escaped += "\\r"; break;
        case '\t': escaped += "\\t"; break;
        default:
            if (byte < 0x20) {
                escaped += "\\u00";
                escaped.push_back(hex[(byte >> 4) & 0x0f]);
                escaped.push_back(hex[byte & 0x0f]);
            } else {
                escaped.push_back(static_cast<char>(byte));
            }
            break;
        }
    }
    return escaped;
}

void print_usage(FILE *stream)
{
    plyfs_cli::print_level1_usage(stream, kIsPlyfs, plyfs_cli::is_zh());
}

void print_subcommand_help(FILE *stream, const wchar_t *command)
{
    if (!plyfs_cli::print_command_or_topic_help(
            stream, command ? command : L"", L"", kIsPlyfs, plyfs_cli::is_zh())) {
        print_usage(stream);
    }
}

void print_human_probe(const std::string &source, const BackendPlan &plan)
{
    const auto &policy = fastfs::security::mount_audit_policy();
    const char *effective_backend = !plan.backend_name.empty()
        ? plan.backend_name.c_str()
        : backend_name(plan.backend);
    std::string plugin_utf8;
    if (!plan.plugin_dll.empty()) to_utf8(plan.plugin_dll, &plugin_utf8);
    std::printf("source: %s\n", source.c_str());
    std::printf("backend: %s\n", effective_backend);
    std::printf("format: %s\n", plan.format_id.c_str());
    std::printf("confidence: %s\n", confidence_name(plan.confidence));
    std::printf("is_directory: %s\n", plan.is_directory ? "true" : "false");
    std::printf("plugin_dll: %s\n", plugin_utf8.empty() ? "(builtin)" : plugin_utf8.c_str());
    std::printf("transport: %s\n", plan.transport.c_str());
    std::printf("block_container: %s\n", plan.block_container.c_str());
    std::printf("volume_layer: %s\n", plan.volume_layer.c_str());
    if (!plan.selected_partition.empty()) {
        std::printf("selected_partition: %s\n", plan.selected_partition.c_str());
    }
    if (!plan.selected_slot.empty()) {
        std::printf("selected_slot: %s\n", plan.selected_slot.c_str());
    }
    if (!plan.selected_image.empty()) {
        std::printf("selected_image: %s\n", plan.selected_image.c_str());
    }
    // 生效的机器级挂载审计策略（第 1 票：只读 ProgramData 默认，不改 wire）。
    std::printf("reparse_policy: %s\n",
        fastfs::security::reparse_policy_name(policy.reparse));
    std::printf("max_existing_entries: %llu\n",
        static_cast<unsigned long long>(policy.max_existing_entries));
    std::printf("max_scan_depth: %u\n", policy.max_scan_depth);
    std::printf("warn_entry_threshold: %llu\n",
        static_cast<unsigned long long>(policy.warn_entry_threshold));
}

void print_json_probe(const std::string &source,
                      const BackendPlan &plan,
                      const fastfs::manifest::ManifestBackendEntry *manifest_entry)
{
    const auto &policy = fastfs::security::mount_audit_policy();
    const char *effective_backend = !plan.backend_name.empty()
        ? plan.backend_name.c_str()
        : backend_name(plan.backend);
    std::string plugin_utf8;
    if (!plan.plugin_dll.empty()) to_utf8(plan.plugin_dll, &plugin_utf8);
    std::string eff_utf8;
    if (!plan.effective_source_path.empty()) to_utf8(plan.effective_source_path, &eff_utf8);

    std::string opts_json = "{";
    for (size_t i = 0; i < plan.validated_options.size(); ++i) {
        if (i > 0) opts_json.push_back(',');
        const auto &kv = plan.validated_options[i];
        const bool is_secret = manifest_entry != nullptr &&
            fastfs::manifest::option_is_sensitive(*manifest_entry, kv.first);
        opts_json += "\"";
        opts_json += json_escape(kv.first);
        opts_json += "\":\"";
        opts_json += is_secret ? std::string("<redacted>") : json_escape(kv.second);
        opts_json += "\"";
    }
    opts_json.push_back('}');

    std::printf(
        "{\"ok\":true,\"command\":\"probe\",\"source\":\"%s\","
        "\"backend\":\"%s\",\"format\":\"%s\",\"confidence\":\"%s\","
        "\"is_directory\":%s,\"plugin_dll\":\"%s\",\"license\":\"%s\","
        "\"transport\":\"%s\",\"block_container\":\"%s\",\"volume_layer\":\"%s\","
        "\"selected_partition\":\"%s\",\"selected_slot\":\"%s\",\"selected_image\":\"%s\","
        "\"effective_source\":\"%s\",\"capabilities\":%s,\"options\":%s,"
        "\"mount_policy\":{\"reparse\":\"%s\",\"max_existing_entries\":%llu,"
        "\"max_scan_depth\":%u,\"warn_entry_threshold\":%llu}}\n",
        json_escape(source).c_str(),
        json_escape(effective_backend).c_str(),
        json_escape(plan.format_id).c_str(),
        confidence_name(plan.confidence),
        plan.is_directory ? "true" : "false",
        json_escape(plugin_utf8).c_str(),
        json_escape(plan.license).c_str(),
        json_escape(plan.transport).c_str(),
        json_escape(plan.block_container).c_str(),
        json_escape(plan.volume_layer).c_str(),
        json_escape(plan.selected_partition).c_str(),
        json_escape(plan.selected_slot).c_str(),
        json_escape(plan.selected_image).c_str(),
        json_escape(eff_utf8).c_str(),
        caps_to_json_array(plan.capabilities).c_str(),
        opts_json.c_str(),
        fastfs::security::reparse_policy_name(policy.reparse),
        static_cast<unsigned long long>(policy.max_existing_entries),
        policy.max_scan_depth,
        static_cast<unsigned long long>(policy.warn_entry_threshold));
}

int run_backends(int argc, wchar_t **argv)
{
    bool json = false;
    std::wstring plugins_dir;
    for (int index = 0; index < argc; ++index) {
        if (plyfs_cli::is_help_flag(argv[index])) {
            print_subcommand_help(stdout, L"backends");
            return static_cast<int>(ExitCode::Ok);
        }
        if (plyfs_cli::is_json_flag(argv[index])) {
            json = true;
            continue;
        }
        if (std::wcscmp(argv[index], L"--plugins-dir") == 0 && index + 1 < argc) {
            plugins_dir = argv[++index];
            continue;
        }
        std::fprintf(stderr, PLYFS_CLI_PREFIX "backends 参数无效\n");
        print_usage(stderr);
        return static_cast<int>(ExitCode::Usage);
    }

    if (plugins_dir.empty()) {
        plugins_dir = fastfs::manifest::executable_plugins_directory();
    }

    if (json) {
        std::string plugins_utf8;
        if (!to_utf8(plugins_dir, &plugins_utf8)) {
            std::printf("{\"ok\":false,\"command\":\"backends\",\"error\":\"invalid_utf8\",\"message\":\"plugins_dir UTF-8 conversion failed\"}\n");
            return static_cast<int>(ExitCode::SourceRejected);
        }
        fastfs_ctrl_client_config cfg;
        fastfs_ctrl_client_config_init(&cfg);
        cfg.plugins_dir_utf8 = plugins_utf8.empty() ? nullptr : plugins_utf8.c_str();
        fastfs_ctrl_client *client = fastfs_ctrl_client_create(&cfg);
        if (!client) {
            std::printf("{\"ok\":false,\"command\":\"backends\",\"error\":\"sdk_init_failed\",\"message\":\"failed to create control client\"}\n");
            return static_cast<int>(ExitCode::SourceRejected);
        }
        char *sdk_json = nullptr;
        const fastfs_ctrl_status_t st = fastfs_ctrl_list_backends(client, &sdk_json);
        fastfs_ctrl_client_destroy(client);
        if (st == FASTFS_CTRL_OK && sdk_json) {
            std::printf("%s\n", sdk_json);
            fastfs_ctrl_string_free(sdk_json);
            return static_cast<int>(ExitCode::Ok);
        }
        if (sdk_json) {
            std::printf("%s\n", sdk_json);
            fastfs_ctrl_string_free(sdk_json);
        } else {
            std::printf("{\"ok\":false,\"command\":\"backends\",\"error\":\"manifest_unreadable\",\"message\":\"failed to load plugins.manifest\"}\n");
        }
        std::fprintf(stderr, PLYFS_CLI_PREFIX "backends 读取 plugins.manifest 失败\n");
        return static_cast<int>(ExitCode::SourceRejected);
    }

    fastfs::manifest::PluginManifest manifest;
    std::string error;
    if (!fastfs::manifest::load_plugin_manifest(plugins_dir, &manifest, &error)) {
        std::fprintf(stderr, PLYFS_CLI_PREFIX "backends 读取 plugins.manifest 失败: %s\n",
                     error.c_str());
        return static_cast<int>(ExitCode::SourceRejected);
    }

    const auto entries = fastfs::manifest::list_backends(manifest, true, false);
    for (const auto &entry : entries) {
        std::string dll_utf8;
        to_utf8(entry.plugin_dll, &dll_utf8);
        std::printf("%s\tdll=%s\tlicense=%s\tpriority=%d\tshell=%s\texts=%zu\topts=%zu\n",
                    entry.name.c_str(),
                    dll_utf8.empty() ? "(builtin)" : dll_utf8.c_str(),
                    entry.license.c_str(),
                    entry.probe_priority,
                    entry.shell_visible ? "true" : "false",
                    entry.extensions.size(),
                    entry.options.size());
    }
    return static_cast<int>(ExitCode::Ok);
}

int print_probe_error(bool json,
                      const std::string &source,
                      const std::string &message)
{
    const std::string safe_source = json_escape(source);
    const std::string safe_message = json_escape(
        message.empty() ? "source rejected" : message);
    if (json) {
        std::printf(
            "{\"ok\":false,\"command\":\"probe\","
            "\"error\":\"source_rejected\",\"source\":\"%s\","
            "\"message\":\"%s\"}\n",
            safe_source.c_str(),
            safe_message.c_str());
    }
    std::fprintf(stderr,
                 PLYFS_CLI_PREFIX "probe rejected '%s': %s\n",
                 source.c_str(),
                 message.empty() ? "source rejected" : message.c_str());
    return static_cast<int>(ExitCode::SourceRejected);
}

int run_probe(int argc, wchar_t **argv)
{
    bool json = false;
    FormatProbeOptions probe_options;
    std::wstring source;
    for (int index = 0; index < argc; ++index) {
        if (plyfs_cli::is_help_flag(argv[index])) {
            print_subcommand_help(stdout, L"probe");
            return static_cast<int>(ExitCode::Ok);
        }
        if (plyfs_cli::is_json_flag(argv[index])) {
            json = true;
            continue;
        }
        if (std::wcscmp(argv[index], L"--rw") == 0) {
            probe_options.want_writable = true;
            continue;
        }
        if (std::wcscmp(argv[index], L"--allow-remote") == 0) {
            probe_options.allow_remote_http = true;
            continue;
        }
#ifdef PLYFS_CLI_BRAND
        if (std::wcscmp(argv[index], L"--frontend") == 0 ||
            std::wcscmp(argv[index], L"-f") == 0) {
            std::string fe_name;
            if (index + 1 >= argc ||
                !ascii_wide_to_lower_string(argv[++index], &fe_name)) {
                std::fprintf(stderr, plyfs_cli::is_zh() ? PLYFS_CLI_PREFIX "probe --frontend 参数无效\n" : PLYFS_CLI_PREFIX "probe --frontend invalid argument\n");
                print_usage(stderr);
                return static_cast<int>(ExitCode::Usage);
            }
            if (fe_name == "projfs") {
                probe_options.is_projfs = true;
            } else if (fe_name == "dokan" || fe_name == "winfsp") {
                probe_options.is_projfs = false;
            } else if (fe_name == "auto") {
                const uint32_t cfg_fe =
                    fastfs::worker::resolve_configured_default_frontend_id(true);
#if defined(UNIONFS_PACKAGE_MIT_ONLY)
                probe_options.is_projfs = true;
                (void)cfg_fe;
#else
                probe_options.is_projfs = (cfg_fe == FASTFS_FRONTEND_PROJFS) ||
                    (cfg_fe == FASTFS_FRONTEND_AUTO &&
                     !probe_optional_driver_dll(L"winfsp-x64.dll", true) &&
                     !fastfs::security::probe_dokany_runtime().ready());
#endif
            } else {
                std::fprintf(stderr,
                             plyfs_cli::is_zh() ? PLYFS_CLI_PREFIX "probe --frontend 仅支持 auto|projfs|dokan|winfsp\n" : PLYFS_CLI_PREFIX "probe --frontend only supports auto|projfs|dokan|winfsp\n");
                return static_cast<int>(ExitCode::Usage);
            }
            continue;
        }
#endif
        if (std::wcscmp(argv[index], L"--backend") == 0 ||
            std::wcscmp(argv[index], L"-b") == 0) {
            if (index + 1 >= argc ||
                !ascii_wide_to_lower_string(argv[++index], &probe_options.backend_override)) {
                std::fprintf(stderr, PLYFS_CLI_PREFIX "probe --backend 参数无效\n");
                print_usage(stderr);
                return static_cast<int>(ExitCode::Usage);
            }
            continue;
        }
        if (std::wcscmp(argv[index], L"--opt") == 0 ||
            std::wcscmp(argv[index], L"-o") == 0) {
            std::pair<std::string, std::string> kv;
            if (index + 1 >= argc || !parse_opt_kv(argv[++index], &kv)) {
                std::fprintf(stderr, PLYFS_CLI_PREFIX "probe --opt 需为 key=value 格式\n");
                print_usage(stderr);
                return static_cast<int>(ExitCode::Usage);
            }
            probe_options.options.push_back(std::move(kv));
            continue;
        }
        if (std::wcscmp(argv[index], L"--plugins-dir") == 0) {
            if (index + 1 >= argc) {
                std::fprintf(stderr, PLYFS_CLI_PREFIX "probe --plugins-dir 缺少目录参数\n");
                print_usage(stderr);
                return static_cast<int>(ExitCode::Usage);
            }
            probe_options.plugins_dir = argv[++index];
            continue;
        }
        if (source.empty()) {
            source = argv[index];
            continue;
        }
        std::fprintf(stderr, plyfs_cli::is_zh() ? PLYFS_CLI_PREFIX "probe 参数无效\n" : PLYFS_CLI_PREFIX "probe invalid arguments\n");
        print_usage(stderr);
        return static_cast<int>(ExitCode::Usage);
    }
    if (source.empty()) {
        std::fprintf(stderr, plyfs_cli::is_zh() ? PLYFS_CLI_PREFIX "probe 缺少 source\n" : PLYFS_CLI_PREFIX "probe missing source\n");
        print_usage(stderr);
        return static_cast<int>(ExitCode::Usage);
    }

    std::string source_utf8;
    if (!to_utf8(source, &source_utf8)) {
        return print_probe_error(json, "<invalid-utf16>", "source UTF-8 编码失败");
    }

    BackendPlan plan;
    std::string error;
    if (!fastfs_resolve_backend_ex(source, probe_options, &plan, &error)) {
        return print_probe_error(json, source_utf8, error);
    }

    fastfs::manifest::ManifestBackendEntry manifest_entry;
    const fastfs::manifest::ManifestBackendEntry *entry_ptr = nullptr;
    const std::wstring pdir = probe_options.plugins_dir.empty()
        ? fastfs::manifest::executable_plugins_directory()
        : probe_options.plugins_dir;
    fastfs::manifest::PluginManifest manifest;
    std::string merr;
    if (!pdir.empty() &&
        fastfs::manifest::load_plugin_manifest(pdir, &manifest, &merr) &&
        fastfs::manifest::find_backend(manifest, plan.backend_name, &manifest_entry, true)) {
        entry_ptr = &manifest_entry;
    }

    if (json) {
        print_json_probe(source_utf8, plan, entry_ptr);
    } else {
        print_human_probe(source_utf8, plan);
    }
    return static_cast<int>(ExitCode::Ok);
}

int print_inspect_error(bool json,
                        const std::string &source,
                        const std::string &message)
{
    const std::string safe_source = json_escape(source);
    const std::string safe_message = json_escape(
        message.empty() ? "inspect failed" : message);
    if (json) {
        std::printf(
            "{\"ok\":false,\"command\":\"inspect\","
            "\"error\":\"inspect_failed\",\"source\":\"%s\","
            "\"message\":\"%s\"}\n",
            safe_source.c_str(),
            safe_message.c_str());
    }
    std::fprintf(stderr,
                 PLYFS_CLI_PREFIX "inspect failed '%s': %s\n",
                 source.c_str(),
                 message.empty() ? "inspect failed" : message.c_str());
    return static_cast<int>(ExitCode::SourceRejected);
}

int run_extract(int argc, wchar_t **argv)
{
    bool json = false;
    bool allow_remote = false;
    std::wstring source_w;
    std::wstring single_inner_w;
    std::wstring single_out_w;
    std::wstring nested_w;
    std::wstring format_w;
    std::wstring inner_format_w;
    std::wstring cache_dir_w;
    uint32_t wim_img_idx = 1u;
    uint32_t block_size = 64u * 1024u;
    std::vector<std::pair<std::string, std::string>> items;

    for (int i = 0; i < argc; ++i) {
        const wchar_t *a = argv[i];
        if (plyfs_cli::is_help_flag(a)) {
            print_subcommand_help(stdout, L"extract");
            return static_cast<int>(ExitCode::Ok);
        }
        if (plyfs_cli::is_json_flag(a)) {
            json = true;
            continue;
        }
        if (std::wcscmp(a, L"--allow-remote") == 0) {
            allow_remote = true;
            continue;
        }
        if ((std::wcscmp(a, L"-o") == 0 || std::wcscmp(a, L"--out") == 0 || std::wcscmp(a, L"--output") == 0) &&
            i + 1 < argc) {
            single_out_w = argv[++i];
            continue;
        }
        if ((std::wcscmp(a, L"--inner") == 0 || std::wcscmp(a, L"--inner-wim") == 0) && i + 1 < argc) {
            nested_w = argv[++i];
            continue;
        }
        if (std::wcscmp(a, L"--img") == 0 && i + 1 < argc) {
            wchar_t *endp = nullptr;
            const unsigned long v = std::wcstoul(argv[++i], &endp, 10);
            if (!endp || *endp != L'\0' || v == 0 || v > 0xFFFFFFFFUL) {
                std::fprintf(stderr, PLYFS_CLI_PREFIX "extract --img must be a positive 1-based integer\n");
                return static_cast<int>(ExitCode::Usage);
            }
            wim_img_idx = static_cast<uint32_t>(v);
            continue;
        }
        if (std::wcscmp(a, L"--format") == 0 && i + 1 < argc) {
            format_w = argv[++i];
            continue;
        }
        if (std::wcscmp(a, L"--inner-format") == 0 && i + 1 < argc) {
            inner_format_w = argv[++i];
            continue;
        }
        if (std::wcscmp(a, L"--cache-dir") == 0 && i + 1 < argc) {
            cache_dir_w = argv[++i];
            continue;
        }
        if (std::wcscmp(a, L"--block-size") == 0 && i + 1 < argc) {
            wchar_t *endp = nullptr;
            const unsigned long v = std::wcstoul(argv[++i], &endp, 10);
            if (!endp || *endp != L'\0' || v < 4096UL) {
                std::fprintf(stderr, PLYFS_CLI_PREFIX "extract --block-size must be >= 4096\n");
                return static_cast<int>(ExitCode::Usage);
            }
            block_size = static_cast<uint32_t>(v);
            continue;
        }
        if (std::wcscmp(a, L"--file") == 0 && i + 1 < argc) {
            std::string pair_u8;
            to_utf8(argv[++i], &pair_u8);
            const size_t eq = pair_u8.find('=');
            if (eq == std::string::npos || eq == 0 || eq + 1 >= pair_u8.size()) {
                std::fprintf(stderr, PLYFS_CLI_PREFIX "extract --file expects <inner_path>=<output_path>\n");
                return static_cast<int>(ExitCode::Usage);
            }
            items.emplace_back(pair_u8.substr(0, eq), pair_u8.substr(eq + 1));
            continue;
        }
        if (a[0] == L'-') {
            std::string a_u8;
            to_utf8(a, &a_u8);
            std::fprintf(stderr, PLYFS_CLI_PREFIX "extract unknown option '%s'\n", a_u8.c_str());
            return static_cast<int>(ExitCode::Usage);
        }
        if (source_w.empty()) {
            source_w = a;
        } else if (single_inner_w.empty()) {
            single_inner_w = a;
        } else {
            std::fprintf(stderr, PLYFS_CLI_PREFIX "extract unexpected positional argument\n");
            return static_cast<int>(ExitCode::Usage);
        }
    }

    if (!single_inner_w.empty()) {
        if (single_out_w.empty()) {
            std::fprintf(stderr, PLYFS_CLI_PREFIX "extract single-file mode requires -o <output_path>\n");
            return static_cast<int>(ExitCode::Usage);
        }
        std::string in_u8, out_u8;
        to_utf8(single_inner_w, &in_u8);
        to_utf8(single_out_w, &out_u8);
        items.emplace_back(std::move(in_u8), std::move(out_u8));
    }

    if (source_w.empty() || items.empty()) {
        std::fprintf(stderr, PLYFS_CLI_PREFIX "extract requires <image|url> and (<inner-path> -o <out> | --file <in>=<out>)\n");
        return static_cast<int>(ExitCode::Usage);
    }

    // Load sibling plyfs-sdk.dll dynamically to avoid adding a static DLL import to plyfs.exe
    HMODULE sdk_mod = nullptr;
    {
        wchar_t exe_buf[32768]{};
        const DWORD n = GetModuleFileNameW(nullptr, exe_buf, 32768);
        if (n > 0 && n < 32768) {
            std::wstring dir(exe_buf, n);
            const size_t slash = dir.find_last_of(L"\\/");
            if (slash != std::wstring::npos) {
                const std::wstring sibling = dir.substr(0, slash + 1) + L"plyfs-sdk.dll";
                sdk_mod = LoadLibraryW(sibling.c_str());
            }
        }
        if (!sdk_mod) {
            sdk_mod = LoadLibraryW(L"plyfs-sdk.dll");
        }
    }
    if (!sdk_mod) {
        if (json) {
            std::printf("{\"ok\":false,\"error\":\"failed to load plyfs-sdk.dll\"}\n");
        } else {
            std::fprintf(stderr, PLYFS_CLI_PREFIX "extract failed: could not load plyfs-sdk.dll\n");
        }
        return static_cast<int>(ExitCode::SourceRejected);
    }

    using ExtractExecFn = int (*)(
        const char *, const char *, const char *, const char *,
        uint32_t, int, const char *, uint32_t,
        const char *const *, const char *const *, size_t, char **);
    using FreeStrFn = void (*)(char *);

    auto *exec_fn = reinterpret_cast<ExtractExecFn>(
        GetProcAddress(sdk_mod, "plyfs_sdk_extract_exec_v1"));
    auto *free_fn = reinterpret_cast<FreeStrFn>(
        GetProcAddress(sdk_mod, "plyfs_sdk_free_string"));
    if (!exec_fn || !free_fn) {
        FreeLibrary(sdk_mod);
        if (json) {
            std::printf("{\"ok\":false,\"error\":\"plyfs-sdk.dll does not export plyfs_sdk_extract_exec_v1\"}\n");
        } else {
            std::fprintf(stderr, PLYFS_CLI_PREFIX "extract failed: plyfs-sdk.dll missing extract ABI\n");
        }
        return static_cast<int>(ExitCode::SourceRejected);
    }

    std::string source_u8, nested_u8, format_u8, inner_format_u8, cache_dir_u8;
    to_utf8(source_w, &source_u8);
    if (!nested_w.empty()) to_utf8(nested_w, &nested_u8);
    if (!format_w.empty()) to_utf8(format_w, &format_u8);
    if (!inner_format_w.empty()) to_utf8(inner_format_w, &inner_format_u8);
    if (!cache_dir_w.empty()) to_utf8(cache_dir_w, &cache_dir_u8);

    std::vector<const char *> inner_ptrs;
    std::vector<const char *> output_ptrs;
    inner_ptrs.reserve(items.size());
    output_ptrs.reserve(items.size());
    for (const auto &kv : items) {
        inner_ptrs.push_back(kv.first.c_str());
        output_ptrs.push_back(kv.second.c_str());
    }

    char *result_json = nullptr;
    const int rc = exec_fn(
        source_u8.c_str(),
        nested_u8.empty() ? nullptr : nested_u8.c_str(),
        format_u8.empty() ? nullptr : format_u8.c_str(),
        inner_format_u8.empty() ? nullptr : inner_format_u8.c_str(),
        wim_img_idx,
        allow_remote ? 1 : 0,
        cache_dir_u8.empty() ? nullptr : cache_dir_u8.c_str(),
        block_size,
        inner_ptrs.data(),
        output_ptrs.data(),
        items.size(),
        &result_json);

    if (result_json) {
        if (json) {
            std::fputs(result_json, stdout);
        } else if (rc != 0) {
            std::fprintf(stderr, PLYFS_CLI_PREFIX "extract failed: %s", result_json);
        } else {
            std::fputs(result_json, stdout);
        }
        free_fn(result_json);
    } else if (rc != 0) {
        std::fprintf(stderr, PLYFS_CLI_PREFIX "extract failed\n");
    }

    FreeLibrary(sdk_mod);
    return rc == 0 ? static_cast<int>(ExitCode::Ok) : static_cast<int>(ExitCode::SourceRejected);
}

int run_inspect(int argc, wchar_t **argv)
{
    bool json = false;
    bool show_stats = false;
    InspectOptions opts;
    std::wstring source;
    for (int index = 0; index < argc; ++index) {
        if (plyfs_cli::is_help_flag(argv[index])) {
            print_subcommand_help(stdout, L"inspect");
            return static_cast<int>(ExitCode::Ok);
        }
        if (plyfs_cli::is_json_flag(argv[index])) {
            json = true;
            continue;
        }
        if (std::wcscmp(argv[index], L"--allow-remote") == 0) {
            opts.allow_remote_http = true;
            continue;
        }
        if (std::wcscmp(argv[index], L"--slot") == 0 ||
            std::wcscmp(argv[index], L"-s") == 0) {
            if (index + 1 >= argc || opts.has_slot_override) {
                std::fprintf(stderr, PLYFS_CLI_PREFIX "inspect --slot 参数无效或重复\n");
                print_usage(stderr);
                return static_cast<int>(ExitCode::Usage);
            }
            const wchar_t *sv = argv[++index];
            if (!sv[0]) {
                std::fprintf(stderr, PLYFS_CLI_PREFIX "inspect --slot 不能为空\n");
                print_usage(stderr);
                return static_cast<int>(ExitCode::Usage);
            }
            unsigned long long acc = 0;
            for (const wchar_t *p = sv; *p; ++p) {
                if (*p < L'0' || *p > L'9') {
                    std::fprintf(stderr, PLYFS_CLI_PREFIX "inspect --slot 必须为非负整数\n");
                    return static_cast<int>(ExitCode::Usage);
                }
                acc = acc * 10ULL + static_cast<unsigned long long>(*p - L'0');
                if (acc > 0x7FFFFFFFULL) {
                    std::fprintf(stderr, PLYFS_CLI_PREFIX "inspect --slot 超出整数范围\n");
                    return static_cast<int>(ExitCode::Usage);
                }
            }
            opts.slot_override = static_cast<int>(acc);
            opts.has_slot_override = true;
            continue;
        }
        if (std::wcscmp(argv[index], L"--plugins-dir") == 0) {
            if (index + 1 >= argc) {
                std::fprintf(stderr, PLYFS_CLI_PREFIX "inspect --plugins-dir 缺少目录参数\n");
                print_usage(stderr);
                return static_cast<int>(ExitCode::Usage);
            }
            opts.plugins_dir = argv[++index];
            continue;
        }
        if (std::wcscmp(argv[index], L"--stats") == 0) {
            show_stats = true;
            continue;
        }
        if (argv[index][0] != L'-' && source.empty()) {
            source = argv[index];
            continue;
        }
        std::fprintf(stderr, plyfs_cli::is_zh() ? PLYFS_CLI_PREFIX "inspect 参数无效\n" : PLYFS_CLI_PREFIX "inspect invalid arguments\n");
        print_usage(stderr);
        return static_cast<int>(ExitCode::Usage);
    }
    if (source.empty()) {
        std::fprintf(stderr, plyfs_cli::is_zh() ? PLYFS_CLI_PREFIX "inspect 缺少 source\n" : PLYFS_CLI_PREFIX "inspect missing source\n");
        print_usage(stderr);
        return static_cast<int>(ExitCode::Usage);
    }

    std::string source_utf8;
    if (!to_utf8(source, &source_utf8)) {
        return print_inspect_error(json, "<invalid-utf16>", "source UTF-8 编码失败");
    }

    if (json) {
        std::string plugins_utf8;
        if (!opts.plugins_dir.empty() && !to_utf8(opts.plugins_dir, &plugins_utf8)) {
            return print_inspect_error(json, source_utf8, "plugins_dir UTF-8 编码失败");
        }
        fastfs_ctrl_client_config cfg;
        fastfs_ctrl_client_config_init(&cfg);
        cfg.plugins_dir_utf8 = plugins_utf8.empty() ? nullptr : plugins_utf8.c_str();
        fastfs_ctrl_client *client = fastfs_ctrl_client_create(&cfg);
        if (!client) {
            return print_inspect_error(json, source_utf8, "failed to create control SDK client");
        }
        fastfs_ctrl_inspect_options c_opts;
        fastfs_ctrl_inspect_options_init(&c_opts);
        c_opts.slot_override = opts.slot_override;
        c_opts.has_slot_override = opts.has_slot_override ? 1u : 0u;
        c_opts.allow_remote_http = opts.allow_remote_http ? 1u : 0u;
        char *sdk_json = nullptr;
        const fastfs_ctrl_status_t st = fastfs_ctrl_inspect(
            client, source_utf8.c_str(), &c_opts, &sdk_json);
        fastfs_ctrl_client_destroy(client);
        if (st == FASTFS_CTRL_OK && sdk_json) {
            std::string out_json(sdk_json);
            if (show_stats && !out_json.empty() && out_json.back() == '}') {
                const auto snap = unionfs_backends::global_io_diagnostics().snapshot();
                out_json.pop_back();
                out_json += ",\"io_counters\":" + unionfs_backends::format_io_diagnostics_json(snap) + "}";
            }
            std::printf("%s\n", out_json.c_str());
            fastfs_ctrl_string_free(sdk_json);
            return static_cast<int>(ExitCode::Ok);
        }
        std::string msg = sdk_json ? std::string(sdk_json) : std::string("inspect failed");
        if (sdk_json) fastfs_ctrl_string_free(sdk_json);
        return print_inspect_error(json, source_utf8, msg);
    }

    InspectResult result;
    std::string error;
    if (!fastfs_inspect_source(source, opts, &result, &error)) {
        return print_inspect_error(json, source_utf8, error);
    }

    const std::string out = fastfs_format_inspect_text(result);
    std::fwrite(out.data(), 1, out.size(), stdout);
    if (show_stats) {
        const auto snap = unionfs_backends::global_io_diagnostics().snapshot();
        const std::string stats_txt = unionfs_backends::format_io_diagnostics_summary(snap);
        std::putchar('\n');
        std::fwrite(stats_txt.data(), 1, stats_txt.size(), stdout);
    }
    return static_cast<int>(ExitCode::Ok);
}

int run_stats(int argc, wchar_t **argv)
{
    bool json = false;
    std::wstring mount_id;
    std::wstring plugins_dir;
    for (int index = 0; index < argc; ++index) {
        if (plyfs_cli::is_help_flag(argv[index])) {
            print_subcommand_help(stdout, L"stats");
            return static_cast<int>(ExitCode::Ok);
        }
        if (plyfs_cli::is_json_flag(argv[index])) {
            json = true;
            continue;
        }
        if (std::wcscmp(argv[index], L"--mount-id") == 0 && index + 1 < argc) {
            mount_id = argv[++index];
            continue;
        }
        if (std::wcscmp(argv[index], L"--plugins-dir") == 0 && index + 1 < argc) {
            plugins_dir = argv[++index];
            continue;
        }
        std::fprintf(stderr, PLYFS_CLI_PREFIX "stats 参数无效\n");
        print_usage(stderr);
        return static_cast<int>(ExitCode::Usage);
    }

    std::string mid_utf8, plugins_utf8;
    if ((!mount_id.empty() && !to_utf8(mount_id, &mid_utf8)) ||
        (!plugins_dir.empty() && !to_utf8(plugins_dir, &plugins_utf8))) {
        std::fprintf(stderr, PLYFS_CLI_PREFIX "stats 参数 UTF-8 编码失败\n");
        return static_cast<int>(ExitCode::Usage);
    }

    fastfs_ctrl_client_config cfg;
    fastfs_ctrl_client_config_init(&cfg);
    cfg.plugins_dir_utf8 = plugins_utf8.empty() ? nullptr : plugins_utf8.c_str();
    fastfs_ctrl_client *client = fastfs_ctrl_client_create(&cfg);
    if (!client) {
        std::fprintf(stderr, PLYFS_CLI_PREFIX "初始化 control SDK 失败\n");
        return static_cast<int>(ExitCode::SourceRejected);
    }

    char *sdk_json = nullptr;
    const fastfs_ctrl_status_t st = fastfs_ctrl_stats(
        client, mid_utf8.empty() ? nullptr : mid_utf8.c_str(), &sdk_json);
    fastfs_ctrl_client_destroy(client);

    if (st != FASTFS_CTRL_OK) {
        if (json && sdk_json) std::printf("%s\n", sdk_json);
        if (sdk_json) fastfs_ctrl_string_free(sdk_json);
        std::fprintf(stderr, PLYFS_CLI_PREFIX "stats 查询失败\n");
        return static_cast<int>(ExitCode::Usage);
    }

    if (json) {
        std::printf("%s\n", sdk_json);
    } else {
        const auto snap = unionfs_backends::global_io_diagnostics().snapshot();
        const std::string summary = unionfs_backends::format_io_diagnostics_summary(snap);
        std::printf("%s\n", sdk_json);
        std::fwrite(summary.data(), 1, summary.size(), stdout);
    }
    fastfs_ctrl_string_free(sdk_json);
    return static_cast<int>(ExitCode::Ok);
}

int run_system_dirs(int argc, wchar_t **argv)
{
    bool json = false;
    std::wstring plugins_dir;
    for (int index = 0; index < argc; ++index) {
        if (plyfs_cli::is_help_flag(argv[index])) {
            print_subcommand_help(stdout, L"system-dirs");
            return static_cast<int>(ExitCode::Ok);
        }
        if (plyfs_cli::is_json_flag(argv[index])) {
            json = true;
            continue;
        }
        if (std::wcscmp(argv[index], L"--plugins-dir") == 0 && index + 1 < argc) {
            plugins_dir = argv[++index];
            continue;
        }
        std::fprintf(stderr, PLYFS_CLI_PREFIX "system-dirs 参数无效\n");
        print_usage(stderr);
        return static_cast<int>(ExitCode::Usage);
    }

    std::string plugins_utf8;
    if (!plugins_dir.empty() && !to_utf8(plugins_dir, &plugins_utf8)) {
        std::fprintf(stderr, PLYFS_CLI_PREFIX "system-dirs 参数 UTF-8 编码失败\n");
        return static_cast<int>(ExitCode::Usage);
    }

    fastfs_ctrl_client_config cfg;
    fastfs_ctrl_client_config_init(&cfg);
    cfg.plugins_dir_utf8 = plugins_utf8.empty() ? nullptr : plugins_utf8.c_str();
    fastfs_ctrl_client *client = fastfs_ctrl_client_create(&cfg);
    if (!client) {
        std::fprintf(stderr, PLYFS_CLI_PREFIX "初始化 control SDK 失败\n");
        return static_cast<int>(ExitCode::SourceRejected);
    }

    char *dirs_json = nullptr;
    char *contract_json = nullptr;
    const fastfs_ctrl_status_t st1 = fastfs_ctrl_get_system_directories(client, &dirs_json);
    const fastfs_ctrl_status_t st2 = fastfs_ctrl_get_domain_contract(client, &contract_json);
    fastfs_ctrl_client_destroy(client);

    if (st1 != FASTFS_CTRL_OK || st2 != FASTFS_CTRL_OK || !dirs_json || !contract_json) {
        if (dirs_json) fastfs_ctrl_string_free(dirs_json);
        if (contract_json) fastfs_ctrl_string_free(contract_json);
        std::fprintf(stderr, PLYFS_CLI_PREFIX "system-dirs 查询失败\n");
        return static_cast<int>(ExitCode::SourceRejected);
    }

    if (json) {
        std::printf("{\"ok\":true,\"command\":\"system-dirs\",\"directories\":%s,\"domain_contract\":%s}\n",
                    dirs_json, contract_json);
    } else {
        std::printf("System Directories:\n%s\n\nDomain Contract:\n%s\n",
                    dirs_json, contract_json);
    }
    fastfs_ctrl_string_free(dirs_json);
    fastfs_ctrl_string_free(contract_json);
    return static_cast<int>(ExitCode::Ok);
}

int print_mount_error(bool json,
                      const std::string &source,
                      const std::string &mount_point,
                      const std::string &message,
                      const fastfs::manager::ProductManagerMountResult *result = nullptr)
{
    const std::string safe_source = json_escape(source);
    const std::string safe_mount_point = json_escape(mount_point);
    const std::string safe_message = json_escape(
        message.empty() ? "manager rejected" : message);
    if (json && result != nullptr && result->open_accepted) {
        std::printf(
            "{\"ok\":false,\"command\":\"mount\",\"error\":\"manager_rejected\","
            "\"accepted\":true,\"source\":\"%s\",\"mount_point\":\"%s\","
            "\"mount_id\":\"%s\",\"mount_state\":\"%s\",\"message\":\"%s\"}\n",
            safe_source.c_str(), safe_mount_point.c_str(),
            runtime_id_hex(result->mount_reply.mount_id).c_str(),
            mount_state_name(result->mount_reply.mount_state), safe_message.c_str());
    } else if (json) {
        std::printf(
            "{\"ok\":false,\"command\":\"mount\","
            "\"error\":\"manager_rejected\",\"source\":\"%s\","
            "\"mount_point\":\"%s\",\"message\":\"%s\"}\n",
            safe_source.c_str(),
            safe_mount_point.c_str(),
            safe_message.c_str());
    }
    std::fprintf(stderr,
                 "%s: mount rejected source='%s' mount_point='%s': %s\n",
                 kCliName,
                 source.c_str(),
                 mount_point.c_str(),
                 message.empty() ? "manager rejected" : message.c_str());
    if (result != nullptr && result->open_accepted) {
        std::fprintf(stderr, "%s: OPEN accepted mount_id='%s' mount_state='%s'\n",
                     kCliName,
                     runtime_id_hex(result->mount_reply.mount_id).c_str(),
                     mount_state_name(result->mount_reply.mount_state));
    }
    const bool zh = plyfs_cli::is_zh();
    const auto pf = fastfs::security::probe_projfs_environment();
    if (!pf.ready()) {
        std::fprintf(stderr, "%s\n",
                     fastfs::security::format_projfs_remediation_hint(pf, zh).c_str());
    } else if (message.find("reparse") != std::string::npos ||
               message.find("placeholder") != std::string::npos ||
               message.find("Prj") != std::string::npos) {
        std::fprintf(stderr, "%s: %s\n", kCliName,
                     zh ? "提示：如目录存在上次异常退出的虚拟化残影，可先运行 `plyfs cleanup-shadow <目录>`。"
                        : "Tip: if the directory has stale virtualization placeholders, run `plyfs cleanup-shadow <dir>` first.");
    } else if (kIsPlyfs && !is_plyfs_windows_service_running()) {
        std::fprintf(stderr, "%s: %s\n", kCliName,
                     zh ? "提示：PlyFS Windows 服务当前未运行；可运行 `plyfs doctor` 检查服务状态，或使用前台免服务直挂：`plyfs mount -d <源路径> <空目录>`（详见 `plyfs help mount direct`）。"
                        : "Tip: PlyFS Windows Service is not running; run `plyfs doctor` or use service-free direct mount: `plyfs mount -d <source> <empty-dir>` (see `plyfs help mount direct`).");
    } else if (kIsPlyfs && message.find("status=5") != std::string::npos) {
        std::fprintf(stderr, "%s: %s\n", kCliName,
                     zh ? "提示：挂载被权限或路径安全策略拒绝（status=5）。请确认源文件可读、挂载点为空且非符号链接；也可先运行 `plyfs probe <源路径>` 检查格式识别。"
                        : "Tip: mount rejected by permission or path safety policy (status=5). Verify source readability and a non-reparse empty mount dir, or run `plyfs probe <source>`.");
    }
    return static_cast<int>(ExitCode::ManagerRejected);
}

std::string effective_managed_mount_frontend_name()
{
#if defined(UNIONFS_PACKAGE_MIT_ONLY)
    return "projfs";
#else
    const std::string ext_fe =
        fastfs::worker::resolve_configured_external_frontend_name();
    if (!ext_fe.empty()) return ext_fe;
    const uint32_t cfg_fe =
        fastfs::worker::resolve_configured_default_frontend_id(true);
    if (cfg_fe == FASTFS_FRONTEND_WINFSP) return "winfsp";
    if (cfg_fe == FASTFS_FRONTEND_SMB) return "smb";
    if (cfg_fe == FASTFS_FRONTEND_DOKAN) return "dokan";
    if (cfg_fe == FASTFS_FRONTEND_PROJFS) return "projfs";
    if (fastfs::security::probe_trusted_winfsp_runtime()) return "winfsp";
    if (fastfs::security::probe_dokany_runtime().ready()) return "dokan";
    return "projfs";
#endif
}

void print_human_mount(const std::string &source,
                       const std::string &mount_point,
                       const fastfs::manager::ProductManagerMountResult &result)
{
    std::printf("source: %s\n", source.c_str());
    std::printf("mount_point: %s\n", mount_point.c_str());
    std::printf("mount_id: %s\n",
                runtime_id_hex(result.mount_reply.mount_id).c_str());
    std::printf("mount_state: %s\n",
                mount_state_name(result.mount_reply.mount_state));
    std::printf("frontend: %s\n", effective_managed_mount_frontend_name().c_str());
    std::printf("mode: readonly\n");
    std::printf("manager: %s\n", result.manager_started ? "started" : "reused");
}

void print_json_mount(const std::string &source,
                      const std::string &mount_point,
                      const fastfs::manager::ProductManagerMountResult &result)
{
    std::printf(
        "{\"ok\":true,\"command\":\"mount\",\"source\":\"%s\","
        "\"mount_point\":\"%s\",\"mount_id\":\"%s\","
        "\"mount_state\":\"%s\",\"frontend\":\"%s\","
        "\"mode\":\"readonly\",\"manager\":\"%s\"}\n",
        json_escape(source).c_str(),
        json_escape(mount_point).c_str(),
        runtime_id_hex(result.mount_reply.mount_id).c_str(),
        mount_state_name(result.mount_reply.mount_state),
        effective_managed_mount_frontend_name().c_str(),
        result.manager_started ? "started" : "reused");
}

int run_mount(int argc, wchar_t **argv)
{
    bool json = false;
    bool wait_ready = true;
    bool have_mode = true;
    bool explicit_readonly_mode = false;
#ifdef PLYFS_CLI_BRAND
    bool want_rw = false;
    std::wstring cow_dir;
    std::string cow_upper_mode;
    std::wstring http_cache_mode;
    std::wstring cache_file;
    std::wstring cache_dir;
    bool fallback_download = false;
#endif
    bool direct = false;
    bool persistent = false;
    bool open_in_explorer = false;
    bool have_reparse_policy = false;
#ifdef PLYFS_CLI_BRAND
    FrontendType explicit_frontend = FrontendType::Auto;
    std::string custom_frontend_name;
#endif
    // FA10 第 2 票：per-mount reparse 策略覆盖（0 = 未指定，用机器级默认）。
    uint64_t reparse_policy_flags = 0;
    std::wstring operation_id_text;
    std::wstring source;
    std::wstring mount_point;
    bool have_mount_point = false;
    std::vector<std::wstring> positional;
    FormatProbeOptions mount_probe_options;
    bool has_explicit_probe_flags = false;
    for (int index = 0; index < argc; ++index) {
        if (plyfs_cli::is_help_flag(argv[index])) {
            print_subcommand_help(stdout, L"mount");
            return static_cast<int>(ExitCode::Ok);
        }
        if (plyfs_cli::is_json_flag(argv[index])) {
            json = true;
        } else if (std::wcscmp(argv[index], L"--wait-ready") == 0) {
            wait_ready = true;
        } else if (std::wcscmp(argv[index], L"--direct") == 0 ||
                   std::wcscmp(argv[index], L"-d") == 0) {
            direct = true;
        } else if (std::wcscmp(argv[index], L"--allow-remote") == 0) {
            mount_probe_options.allow_remote_http = true;
            has_explicit_probe_flags = true;
#ifdef PLYFS_CLI_BRAND
        } else if ((std::wcscmp(argv[index], L"--frontend") == 0 ||
                    std::wcscmp(argv[index], L"-f") == 0) &&
                   index + 1 < argc) {
            std::string fe_name;
            if (!ascii_wide_to_lower_string(argv[++index], &fe_name)) {
                std::fprintf(stderr, plyfs_cli::is_zh() ? "%s: mount --frontend 参数无效\n" : "%s: mount --frontend invalid argument\n", kCliName);
                return static_cast<int>(ExitCode::Usage);
            }
            if (fe_name == "auto") {
                explicit_frontend = FrontendType::Auto;
                custom_frontend_name.clear();
            } else if (fe_name == "projfs") {
                explicit_frontend = FrontendType::ProjFs;
                custom_frontend_name.clear();
            } else if (fe_name == "dokan") {
                explicit_frontend = FrontendType::Dokan;
                custom_frontend_name.clear();
            } else if (fe_name == "winfsp") {
                explicit_frontend = FrontendType::WinFsp;
                custom_frontend_name.clear();
            } else if (fe_name == "smb" || fe_name == "smb3" || fe_name == "smb-loopback") {
                explicit_frontend = FrontendType::Smb;
                custom_frontend_name.clear();
            } else {
                bool valid = !fe_name.empty() && fe_name.size() <= 48;
                for (char ch : fe_name) {
                    if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
                          ch == '-' || ch == '_')) {
                        valid = false;
                        break;
                    }
                }
                if (!valid) {
                    std::fprintf(stderr, plyfs_cli::is_zh() ? "%s: mount --frontend 名称无效: %s\n" : "%s: mount --frontend unknown name: %s\n", kCliName, fe_name.c_str());
                    return static_cast<int>(ExitCode::Usage);
                }
                explicit_frontend = FrontendType::Auto;
                custom_frontend_name = fe_name;
            }
#endif
        } else if (std::wcscmp(argv[index], L"--rw") == 0) {
#ifdef PLYFS_CLI_BRAND
            want_rw = true;
            have_mode = true;
            explicit_readonly_mode = false;
#else
            std::fprintf(stderr, "%s: mount 当前只支持 --mode readonly\n", kCliName);
            print_usage(stderr);
            return static_cast<int>(ExitCode::Usage);
#endif
        } else if ((std::wcscmp(argv[index], L"--backend") == 0 ||
                    std::wcscmp(argv[index], L"-b") == 0) &&
                   index + 1 < argc) {
            if (!ascii_wide_to_lower_string(argv[++index], &mount_probe_options.backend_override)) {
                std::fprintf(stderr, "%s: mount --backend 参数无效\n", kCliName);
                print_usage(stderr);
                return static_cast<int>(ExitCode::Usage);
            }
            has_explicit_probe_flags = true;
        } else if ((std::wcscmp(argv[index], L"--opt") == 0 ||
                    std::wcscmp(argv[index], L"-o") == 0) &&
                   index + 1 < argc) {
            std::pair<std::string, std::string> kv;
            if (!parse_opt_kv(argv[++index], &kv)) {
                std::fprintf(stderr, "%s: mount --opt 需为 key=value 格式\n", kCliName);
                print_usage(stderr);
                return static_cast<int>(ExitCode::Usage);
            }
            mount_probe_options.options.push_back(std::move(kv));
            has_explicit_probe_flags = true;
        } else if (std::wcscmp(argv[index], L"--plugins-dir") == 0 &&
                   index + 1 < argc) {
            mount_probe_options.plugins_dir = argv[++index];
        } else if (std::wcscmp(argv[index], L"--mode") == 0 &&
                   index + 1 < argc) {
            const std::wstring mode = argv[++index];
            if (mode == L"readonly") {
                have_mode = true;
                explicit_readonly_mode = true;
#ifdef PLYFS_CLI_BRAND
                want_rw = false;
#endif
            }
#ifdef PLYFS_CLI_BRAND
            else if (mode == L"rw" || mode == L"readwrite") {
                have_mode = true;
                explicit_readonly_mode = false;
                want_rw = true;
            }
#endif
            else {
                std::fprintf(stderr, "%s: mount 当前只支持 --mode readonly%s\n",
                             kCliName, kIsPlyfs ? " 或 --direct 下的 --mode rw" : "");
                print_usage(stderr);
                return static_cast<int>(ExitCode::Usage);
            }
        } else if ((std::wcscmp(argv[index], L"--mount-point") == 0 ||
                    std::wcscmp(argv[index], L"-m") == 0) &&
                   index + 1 < argc) {
            if (have_mount_point) {
                std::fprintf(stderr, "%s: mount 重复指定 --mount-point\n", kCliName);
                print_usage(stderr);
                return static_cast<int>(ExitCode::Usage);
            }
            have_mount_point = true;
            mount_point = argv[++index];
        } else if (std::wcscmp(argv[index], L"--reparse-policy") == 0 &&
                   index + 1 < argc) {
            if (have_reparse_policy) {
                std::fprintf(stderr, "%s: mount 重复指定 --reparse-policy\n", kCliName);
                print_usage(stderr);
                return static_cast<int>(ExitCode::Usage);
            }
            const std::wstring policy = argv[++index];
            if (policy == L"fail") {
                reparse_policy_flags = FASTFS_MOUNT_FLAG_REPARSE_POLICY_FAIL;
            } else if (policy == L"warn") {
                reparse_policy_flags = FASTFS_MOUNT_FLAG_REPARSE_POLICY_WARN;
            } else if (policy == L"ignore") {
                reparse_policy_flags = FASTFS_MOUNT_FLAG_REPARSE_POLICY_IGNORE;
            } else {
                std::fprintf(stderr,
                             "%s: mount --reparse-policy 只接受 fail|warn|ignore\n", kCliName);
                print_usage(stderr);
                return static_cast<int>(ExitCode::Usage);
            }
            have_reparse_policy = true;
        } else if (std::wcscmp(argv[index], L"--persistent") == 0) {
            if (persistent) {
                std::fprintf(stderr, "%s: mount 重复指定 --persistent\n", kCliName);
                print_usage(stderr);
                return static_cast<int>(ExitCode::Usage);
            }
            persistent = true;
        } else if (kIsPlyfs && std::wcscmp(argv[index], L"--open") == 0) {
            open_in_explorer = true;
        } else if (std::wcscmp(argv[index], L"--operation-id") == 0 &&
                   index + 1 < argc) {
            if (!operation_id_text.empty()) {
                std::fprintf(stderr, "%s: mount 重复指定 --operation-id\n", kCliName);
                print_usage(stderr);
                return static_cast<int>(ExitCode::Usage);
            }
            operation_id_text = argv[++index];
#ifdef PLYFS_CLI_BRAND
        } else if (std::wcscmp(argv[index], L"--cow") == 0 && index + 1 < argc) {
            cow_dir = argv[++index];
        } else if ((std::wcscmp(argv[index], L"--cow-upper") == 0 ||
                    std::wcscmp(argv[index], L"--upper") == 0) && index + 1 < argc) {
            if (!ascii_wide_to_lower_string(argv[++index], &cow_upper_mode) ||
                (cow_upper_mode != "auto" && cow_upper_mode != "local" &&
                 cow_upper_mode != "dir" && cow_upper_mode != "ntfs" &&
                 cow_upper_mode != "posix" && cow_upper_mode != "disk" &&
                 cow_upper_mode != "slab")) {
                std::fprintf(stderr, plyfs_cli::is_zh() ? "%s: mount --cow-upper 仅支持 auto|local|slab\n" : "%s: mount --cow-upper only supports auto|local|slab\n", kCliName);
                return static_cast<int>(ExitCode::Usage);
            }
        } else if (std::wcscmp(argv[index], L"--http-cache") == 0 && index + 1 < argc) {
            std::string m_utf8;
            const std::wstring raw_m = argv[++index];
            unionfs_backends::HttpCacheMode parsed_mode = unionfs_backends::HttpCacheMode::Sparse;
            if (!ascii_wide_to_lower_string(raw_m, &m_utf8) ||
                !unionfs_backends::HttpRangeBlockImagePort::parse_cache_mode(m_utf8, &parsed_mode)) {
                std::fprintf(stderr, plyfs_cli::is_zh() ? "%s: mount --http-cache 仅支持 sparse|none|full\n" : "%s: mount --http-cache only supports sparse|none|full\n", kCliName);
                return static_cast<int>(ExitCode::Usage);
            }
            http_cache_mode.assign(m_utf8.begin(), m_utf8.end());
        } else if (std::wcscmp(argv[index], L"--cache-file") == 0 && index + 1 < argc) {
            cache_file = argv[++index];
        } else if (std::wcscmp(argv[index], L"--cache-dir") == 0 && index + 1 < argc) {
            cache_dir = argv[++index];
        } else if (std::wcscmp(argv[index], L"--fallback-download") == 0) {
            fallback_download = true;
#endif
        } else if (argv[index][0] != L'-' && positional.size() < 2) {
            positional.push_back(argv[index]);
        } else {
            std::fprintf(stderr, plyfs_cli::is_zh() ? "%s: mount 参数无效\n" : "%s: mount invalid arguments\n", kCliName);
            print_usage(stderr);
            return static_cast<int>(ExitCode::Usage);
        }
    }
    if (!positional.empty()) source = positional[0];
    if (positional.size() >= 2) {
        if ((!direct && !kIsPlyfs) || have_mount_point) {
            std::fprintf(stderr, plyfs_cli::is_zh() ? "%s: mount 参数无效\n" : "%s: mount invalid arguments\n", kCliName);
            print_usage(stderr);
            return static_cast<int>(ExitCode::Usage);
        }
        have_mount_point = true;
        mount_point = positional[1];
    }
    // sftp:// 与 fusewire:// 远程/用户态挂载自动路由至进程内直挂（不进入受限本地句柄 Manager/Service 通道）
    const bool is_sftp_source = sftp_backend::is_sftp_uri_w(source);
    const bool is_rclone_source =
        source.size() >= 9 && _wcsnicmp(source.c_str(), L"rclone://", 9) == 0;
    const bool is_torrent_source =
        (source.size() >= 10 && _wcsnicmp(source.c_str(), L"torrent://", 10) == 0) ||
        (source.size() >= 7 && _wcsnicmp(source.c_str(), L"magnet:", 7) == 0);
#ifdef PLYFS_CLI_BRAND
    const bool is_fusewire_source = is_fusewire_uri_w(source);
#else
    const bool is_fusewire_source = false;
#endif
    if ((is_sftp_source || is_fusewire_source || is_rclone_source || is_torrent_source) && kIsPlyfs && !direct) {
        if (persistent || have_reparse_policy || !operation_id_text.empty()) {
            const char *scheme_lbl = is_fusewire_source ? "fusewire://"
                : (is_rclone_source ? "rclone://" : (is_torrent_source ? "torrent://" : "sftp://"));
            std::fprintf(stderr,
                         "%s: %s 挂载当前以交互直挂模式运行，不支持 --persistent/--reparse-policy/--operation-id\n",
                         kCliName, scheme_lbl);
            return static_cast<int>(ExitCode::Usage);
        }
        direct = true;
    }
    if ((is_rclone_source || is_torrent_source) && direct) {
        mount_probe_options.allow_remote_http = true;
    }
#ifdef PLYFS_CLI_BRAND
    const bool is_http_source = unionfs_backends::is_remote_network_url(source);
    const bool has_http_cli_flags =
        !http_cache_mode.empty() || !cache_file.empty() || !cache_dir.empty() || fallback_download;
    if (is_http_source && (has_http_cli_flags || !cow_dir.empty() || direct)) {
        mount_probe_options.allow_remote_http = true;
    }
    if (!cow_dir.empty()) {
        if (want_rw) {
            std::fprintf(stderr, plyfs_cli::is_zh() ? "%s: --cow 不可与 --rw 同时使用（下层保持只读）\n" : "%s: --cow cannot be combined with --rw (lower layer stays read-only)\n", kCliName);
            return static_cast<int>(ExitCode::Usage);
        }
        if (persistent || have_reparse_policy || !operation_id_text.empty()) {
            std::fprintf(stderr, "%s: --cow 当前以直挂模式运行，不支持 --persistent/--reparse-policy/--operation-id\n", kCliName);
            return static_cast<int>(ExitCode::Usage);
        }
        direct = true;
    } else if (!direct && have_mount_point &&
               !persistent && !have_reparse_policy && operation_id_text.empty() &&
               ((is_http_source && has_http_cli_flags) ||
                plyfs_cli::is_windows_drive_mount_point_w(mount_point) ||
                explicit_frontend != FrontendType::Auto ||
                !custom_frontend_name.empty())) {
        direct = true;
    }

    ScopedWinEnvVar env_cache_mode;
    ScopedWinEnvVar env_cache_file;
    ScopedWinEnvVar env_cache_dir;
    ScopedWinEnvVar env_fallback_dl;
    if (!http_cache_mode.empty()) {
        env_cache_mode.set(L"PLYFS_HTTP_CACHE_MODE", http_cache_mode);
        if (http_cache_mode == L"full") {
            env_fallback_dl.set(L"PLYFS_HTTP_FALLBACK_DOWNLOAD", L"1");
        }
    }
    if (!cache_file.empty()) {
        env_cache_file.set(L"PLYFS_HTTP_CACHE_FILE", canonicalize_local_path_preserve_fragment(cache_file));
    }
    if (!cache_dir.empty()) {
        env_cache_dir.set(L"PLYFS_HTTP_CACHE_DIR", canonicalize_local_path_preserve_fragment(cache_dir));
    }
    if (fallback_download) {
        env_fallback_dl.set(L"PLYFS_HTTP_FALLBACK_DOWNLOAD", L"1");
    }
    if (!cow_dir.empty()) {
        cow_dir = canonicalize_local_path_preserve_fragment(cow_dir);
    }
#endif
    if (direct) {
        if (source.empty() || !have_mount_point || mount_point.empty() || persistent || have_reparse_policy || !operation_id_text.empty()) {
            std::fprintf(stderr, "%s: mount --direct 需要 <source> 与挂载目录（<mount-point> 或 --mount-point <dir>），不支持 --persistent/--reparse-policy\n", kCliName);
            print_usage(stderr);
            return static_cast<int>(ExitCode::Usage);
        }
#ifdef PLYFS_CLI_BRAND
        (void)explicit_readonly_mode;
        return run_direct_mount_inprocess(
            source, mount_point, mount_probe_options, !want_rw,
            explicit_frontend, custom_frontend_name, cow_dir, cow_upper_mode);
#else
        std::fprintf(stderr, "%s: 请使用 plyfs mount --direct 执行直挂\n", kCliName);
        return static_cast<int>(ExitCode::Usage);
#endif
    }
#ifdef PLYFS_CLI_BRAND
    if (want_rw) {
        std::fprintf(stderr,
                     plyfs_cli::is_zh() ? "%s: --rw 可写挂载当前仅支持 --direct 前台直挂或 sftp:// 远程挂载（服务托管挂载保持只读）\n" : "%s: --rw writable mount currently requires --direct foreground mode or sftp:// (service mounts stay read-only)\n",
                     kCliName);
        return static_cast<int>(ExitCode::Usage);
    }
#endif
    if (source.empty() || !have_mode || !wait_ready ||
        (have_mount_point && mount_point.empty())) {
        std::fprintf(stderr,
                     "%s: mount 需要有效 source；"
                     "显式目录可作为第二个位置参数或 --mount-point 传入，--persistent/--reparse-policy/--operation-id 也要求它\n",
                     kCliName);
        print_usage(stderr);
        return static_cast<int>(ExitCode::Usage);
    }
    if (!have_mount_point && (persistent || have_reparse_policy || !operation_id_text.empty())) {
        std::fprintf(stderr, "%s: --persistent、--reparse-policy、--operation-id 要求显式挂载目录（第二位置参数或 --mount-point）；"
                             "自动目录只支持 temporary\n",
                     kCliName);
        return static_cast<int>(ExitCode::Usage);
    }

    fastfs_runtime_id operation_id{};
    fastfs_runtime_id_init(&operation_id);
    if (persistent) {
        if (operation_id_text.empty() && kIsPlyfs) {
            if (!generate_random_operation_id(&operation_id)) {
                std::fprintf(stderr, "%s: 无法自动生成 --operation-id\n", kCliName);
                return static_cast<int>(ExitCode::ManagerRejected);
            }
        } else {
            std::string operation_id_utf8;
            std::string parse_error;
            if (operation_id_text.empty() ||
                !to_utf8(operation_id_text, &operation_id_utf8) ||
                !fastfs::manager::parse_caller_mount_operation_id(
                    operation_id_utf8, &operation_id, &parse_error)) {
                std::fprintf(stderr,
                             "%s: --persistent 必须配合非零 32 位十六进制 --operation-id\n",
                             kCliName);
                print_usage(stderr);
                return static_cast<int>(ExitCode::Usage);
            }
        }
    } else if (!operation_id_text.empty()) {
        std::fprintf(stderr,
                     "%s: --operation-id 只能与 --persistent 一起使用\n",
                     kCliName);
        print_usage(stderr);
        return static_cast<int>(ExitCode::Usage);
    }

    if (kIsPlyfs) {
        source = canonicalize_local_path_preserve_fragment(source);
        if (have_mount_point && !mount_point.empty()) {
            mount_point = canonicalize_local_path_preserve_fragment(mount_point);
        }
    }

    std::string source_utf8;
    std::string mount_point_utf8;
    if (!to_utf8(source, &source_utf8) || !to_utf8(mount_point, &mount_point_utf8)) {
        return print_mount_error(json,
                                 "<invalid-utf16>",
                                 "<invalid-utf16>",
                                 "mount 路径 UTF-8 编码失败");
    }

    if (has_explicit_probe_flags) {
        mount_probe_options.is_projfs =
            (effective_managed_mount_frontend_name() == "projfs");
        BackendPlan pre_plan;
        std::string pre_error;
        if (!fastfs_resolve_backend_ex(source, mount_probe_options, &pre_plan, &pre_error)) {
            return print_mount_error(json, source_utf8, mount_point_utf8, pre_error);
        }
        if (!pre_plan.effective_source_path.empty()) {
            source = pre_plan.effective_source_path;
        }
        if (!mount_probe_options.backend_override.empty() &&
            source.rfind(L"#backend=") == std::wstring::npos) {
            source += L"#backend=" + std::wstring(
                mount_probe_options.backend_override.begin(),
                mount_probe_options.backend_override.end());
        }
    }

    fastfs::manager::ProductManagerMountConfig config;
    config.manager_namespace_suffix = g_test_manager_namespace;
    config.source = source;
    config.mount_point = mount_point;
    config.mount_flags = reparse_policy_flags;
    if (persistent) {
        config.lifetime_mode = FASTFS_MANAGER_MOUNT_LIFETIME_PERSISTENT;
        config.operation_id = operation_id;
    }
    fastfs::manager::ProductManagerMountResult result;
    std::string error;
    if (!fastfs::manager::mount_product_manager_entry(config, &result, &error)) {
        if (result.persistent_intent_saved) {
            const std::string operation_hex =
                fastfs::manager::caller_mount_operation_id_hex(
                    result.operation_id);
            const std::string mount_hex = runtime_id_hex(
                result.persistent_mount_id);
            const bool explicitly_unsupported =
                result.mount_reply.status == FASTFS_STATUS_UNSUPPORTED;
            const char *accepted = explicitly_unsupported ? "false" : "null";
            const char *failure = explicitly_unsupported ? "unsupported" :
                                  "submission_outcome_unknown";
            if (json) {
                std::printf(
                    "{\"ok\":false,\"command\":\"mount\",\"error\":\"%s\","
                    "\"intent_saved\":true,\"accepted\":%s,"
                    "\"operation_id\":\"%s\",\"persistent_mount_id\":\"%s\","
                    "\"message\":\"%s\"}\n",
                    failure, accepted, operation_hex.c_str(), mount_hex.c_str(),
                    json_escape(error).c_str());
            }
            std::fprintf(stderr,
                         "%s: persistent MOUNT %s; intent saved operation_id='%s' "
                         "persistent_mount_id='%s'; retry with the same operation-id: %s\n",
                         kCliName,
                         explicitly_unsupported ? "not accepted (UNSUPPORTED)" :
                                                  "outcome unknown",
                         operation_hex.c_str(), mount_hex.c_str(),
                         error.empty() ? "Manager rejected" : error.c_str());
            return static_cast<int>(ExitCode::ManagerRejected);
        }
        const std::string actual_mount_point = result.mount_point.empty()
            ? mount_point_utf8 : result.mount_point;
        return print_mount_error(json, source_utf8, actual_mount_point, error, &result);
    }
    if (mount_point_utf8.empty()) mount_point_utf8 = result.mount_point;
    if (open_in_explorer && !mount_point_utf8.empty()) {
        std::wstring open_dir;
        if (fastfs::worker::utf8_to_wide(mount_point_utf8, &open_dir) && !open_dir.empty()) {
            (void)ShellExecuteW(nullptr, L"explore", open_dir.c_str(),
                                nullptr, nullptr, SW_SHOWNORMAL);
        }
    }
    if (json) {
        print_json_mount(source_utf8, mount_point_utf8, result);
    } else {
        print_human_mount(source_utf8, mount_point_utf8, result);
    }
    return static_cast<int>(ExitCode::Ok);
}

int print_run_error(bool json,
                    const std::string &source,
                    const std::string &mount_point,
                    const std::string &message)
{
    const std::string safe_message = json_escape(
        message.empty() ? "manager rejected" : message);
    if (json) {
        std::printf(
            "{\"ok\":false,\"command\":\"run\","
            "\"error\":\"manager_rejected\",\"source\":\"%s\","
            "\"mount_point\":\"%s\",\"message\":\"%s\"}\n",
            json_escape(source).c_str(),
            json_escape(mount_point).c_str(),
            safe_message.c_str());
    }
    std::fprintf(stderr,
                 PLYFS_CLI_PREFIX "run rejected source='%s' mount_point='%s': %s\n",
                 source.c_str(),
                 mount_point.c_str(),
                 message.empty() ? "manager rejected" : message.c_str());
    const auto pf = fastfs::security::probe_projfs_environment();
    if (!pf.ready()) {
        std::fprintf(stderr, "%s\n", fastfs::security::format_projfs_remediation_hint(pf).c_str());
    } else if (message.find("reparse") != std::string::npos ||
               message.find("placeholder") != std::string::npos ||
               message.find("Prj") != std::string::npos) {
        std::fprintf(stderr, "%s: 提示：如目录存在上次异常退出的虚拟化残影，可先运行 `%s cleanup-shadow <目录>`。\n",
                     kCliName, kCliName);
    }
    return static_cast<int>(ExitCode::ManagerRejected);
}

void print_human_run(const std::string &source,
                     const std::string &mount_point,
                     const std::string &executable,
                     const fastfs::manager::ProductManagerRunResult &result)
{
    std::printf("source: %s\n", source.c_str());
    std::printf("mount_point: %s\n", mount_point.c_str());
    std::printf("mount_id: %s\n",
                runtime_id_hex(result.mount_reply.mount_id).c_str());
    std::printf("mount_state: %s\n",
                mount_state_name(result.mount_reply.mount_state));
    std::printf("frontend: projfs\n");
    std::printf("mode: readonly\n");
    std::printf("wait_for_exit: true\n");
    std::printf("executable: %s\n", executable.c_str());
    std::printf("manager: %s\n", result.manager_started ? "started" : "reused");
    std::printf("reconnected: %s\n", result.reconnected ? "true" : "false");
    std::printf("process_state: %s\n",
                run_state_name(result.run_reply.process_state));
    std::printf("exit_code: %lu\n",
                static_cast<unsigned long>(result.run_reply.exit_code));
    std::printf("exit_code_valid: %s\n",
                result.run_reply.exit_code_valid != 0 ? "true" : "false");
}

void print_json_run(const std::string &source,
                    const std::string &mount_point,
                    const std::string &executable,
                    const fastfs::manager::ProductManagerRunResult &result)
{
    std::printf(
        "{\"ok\":true,\"command\":\"run\",\"source\":\"%s\","
        "\"mount_point\":\"%s\",\"mount_id\":\"%s\","
        "\"mount_state\":\"%s\",\"frontend\":\"projfs\","
        "\"mode\":\"readonly\",\"wait_for_exit\":true,"
        "\"executable\":\"%s\",\"manager\":\"%s\","
        "\"reconnected\":%s,\"process_state\":\"%s\","
        "\"exit_code\":%lu,\"exit_code_valid\":%s}\n",
        json_escape(source).c_str(),
        json_escape(mount_point).c_str(),
        runtime_id_hex(result.mount_reply.mount_id).c_str(),
        mount_state_name(result.mount_reply.mount_state),
        json_escape(executable).c_str(),
        result.manager_started ? "started" : "reused",
        result.reconnected ? "true" : "false",
        run_state_name(result.run_reply.process_state),
        static_cast<unsigned long>(result.run_reply.exit_code),
        result.run_reply.exit_code_valid != 0 ? "true" : "false");
}

int run_run(int argc, wchar_t **argv)
{
    bool json = false;
    bool separator = false;
    bool wait_ready = false;
    bool have_mode = false;
    std::wstring source;
    std::wstring mount_point;
    std::wstring executable;
    std::wstring argument;
    unsigned int program_count = 0;

    for (int index = 0; index < argc; ++index) {
        if (!separator) {
            if (plyfs_cli::is_help_flag(argv[index])) {
                print_subcommand_help(stdout, L"run");
                return static_cast<int>(ExitCode::Ok);
            }
            if (std::wcscmp(argv[index], L"--") == 0) {
                separator = true;
                continue;
            }
            if (plyfs_cli::is_json_flag(argv[index])) {
                json = true;
                continue;
            }
            if (std::wcscmp(argv[index], L"--wait-ready") == 0) {
                wait_ready = true;
                continue;
            }
            if (std::wcscmp(argv[index], L"--mode") == 0) {
                if (have_mode || index + 1 >= argc ||
                    std::wcscmp(argv[index + 1], L"readonly") != 0) {
                    std::fprintf(stderr,
                                 PLYFS_CLI_PREFIX "run 当前只支持 --mode readonly\n");
                    print_usage(stderr);
                    return static_cast<int>(ExitCode::Usage);
                }
                ++index;
                have_mode = true;
                continue;
            }
            if (std::wcscmp(argv[index], L"--mount-point") == 0 ||
                std::wcscmp(argv[index], L"-m") == 0) {
                if (!mount_point.empty() || index + 1 >= argc) {
                    std::fprintf(stderr,
                                 PLYFS_CLI_PREFIX "run --mount-point 参数无效\n");
                    print_usage(stderr);
                    return static_cast<int>(ExitCode::Usage);
                }
                mount_point = argv[++index];
                continue;
            }
            if (source.empty()) {
                source = argv[index];
                continue;
            }
            std::fprintf(stderr, PLYFS_CLI_PREFIX "run 参数无效\n");
            print_usage(stderr);
            return static_cast<int>(ExitCode::Usage);
        }

        if (program_count == 0) {
            executable = argv[index];
        } else if (program_count == 1) {
            argument = argv[index];
        } else {
            std::fprintf(stderr,
                         PLYFS_CLI_PREFIX "run 当前最多接受一个进程参数\n");
            print_usage(stderr);
            return static_cast<int>(ExitCode::Usage);
        }
        ++program_count;
    }

    if (source.empty() || mount_point.empty() || !have_mode || !wait_ready ||
        !separator || executable.empty()) {
        std::fprintf(stderr,
                     PLYFS_CLI_PREFIX "run 需要 source、--mount-point、--mode readonly、"
                     "--wait-ready、-- 和绝对可执行文件\n");
        print_usage(stderr);
        return static_cast<int>(ExitCode::Usage);
    }

    std::string source_utf8;
    std::string mount_point_utf8;
    std::string executable_utf8;
    if (!to_utf8(source, &source_utf8) ||
        !to_utf8(mount_point, &mount_point_utf8) ||
        !to_utf8(executable, &executable_utf8)) {
        return print_run_error(json,
                               "<invalid-utf16>",
                               "<invalid-utf16>",
                               "run 路径 UTF-8 编码失败");
    }

    fastfs::manager::ProductManagerRunConfig config;
    config.manager_namespace_suffix = g_test_manager_namespace;
    config.source = source;
    config.mount_point = mount_point;
    config.executable_path = executable;
    config.argument = argument;
    fastfs::manager::ProductManagerRunResult result;
    std::string error;
    if (!fastfs::manager::run_product_manager_entry(config, &result, &error)) {
        return print_run_error(json, source_utf8, mount_point_utf8, error);
    }
    if (json) {
        print_json_run(source_utf8, mount_point_utf8, executable_utf8, result);
    } else {
        print_human_run(source_utf8, mount_point_utf8, executable_utf8, result);
    }
    return static_cast<int>(result.run_reply.exit_code);
}

int print_list_error(bool json, const std::string &message)
{
    const std::string safe_message = json_escape(
        message.empty() ? "manager rejected" : message);
    if (json) {
        std::printf(
            "{\"ok\":false,\"command\":\"list\","
            "\"error\":\"manager_rejected\",\"message\":\"%s\"}\n",
            safe_message.c_str());
    }
    std::fprintf(stderr,
                 "%s: list rejected: %s\n",
                 kCliName,
                 message.empty() ? "manager rejected" : message.c_str());
    if (!json && message.find("Service registration") != std::string::npos) {
        std::fprintf(stderr, "%s\n", plyfs_cli::is_zh()
            ? "提示: PlyFS Windows 服务未运行。后台挂载、list/status/unmount 与右键菜单依赖该服务；\n"
              "      请以管理员身份运行安装程序并勾选服务安装，或运行 `plyfs doctor` 查看状态。\n"
              "      无服务时可使用 `plyfs mount --direct <镜像> <目录>` 进行前台直挂。"
            : "Hint: PlyFS Windows Service is not running (required for background mounts, list/status/unmount, and Explorer menu).\n"
              "      Re-run the installer as Administrator with the service option enabled, or run `plyfs doctor`.\n"
              "      Without the service, use `plyfs mount --direct <source> <dir>` for foreground mounts.");
    }
    return static_cast<int>(ExitCode::ManagerRejected);
}

bool worker_observed(const fastfs_manager_mount_record &record)
{
    return record.worker_id_valid != 0 &&
        record.observation != FASTFS_MANAGER_MOUNT_OBSERVATION_UNTRUSTED;
}

size_t utf8_display_width(const std::string &s)
{
    size_t width = 0;
    for (size_t i = 0; i < s.size();) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        if (c < 0x80) {
            ++width;
            ++i;
        } else if ((c & 0xE0) == 0xC0) {
            ++width;
            i += 2;
        } else if ((c & 0xF0) == 0xE0) {
            width += 2;
            i += 3;
        } else if ((c & 0xF8) == 0xF0) {
            width += 2;
            i += 4;
        } else {
            ++width;
            ++i;
        }
    }
    return width;
}

void print_padded_col(const std::string &text, size_t col_width)
{
    std::fputs(text.c_str(), stdout);
    const size_t w = utf8_display_width(text);
    const size_t pad = (w < col_width) ? (col_width - w) : 0;
    for (size_t i = 0; i < pad + 2; ++i) {
        std::putchar(' ');
    }
}

void print_plyfs_table_list(const fastfs::manager::ProductManagerListResult &result,
                            bool include_all)
{
    const auto metas = load_active_mounts_meta();
    struct Row final {
        std::string id;
        std::string type;
        std::string state;
        std::string mount_point;
        std::string source;
    };
    std::vector<Row> rows;
    rows.reserve(result.records.size());
    size_t hidden_history = 0;
    size_t w_id = 8;
    size_t w_type = 4;
    size_t w_state = 5;
    size_t w_mp = 10;
    for (const auto &record : result.records) {
        const bool is_terminal =
            record.mount_state == FASTFS_MOUNT_STATE_STOPPED ||
            record.mount_state == FASTFS_MOUNT_STATE_FAILED;
        if (!include_all && is_terminal) {
            ++hidden_history;
            continue;
        }
        const std::string full_id = optional_runtime_id_hex(record.mount_id_valid, record.mount_id);
        const ActiveMountMetaEntry *meta = find_active_meta_by_id(metas, full_id);
        Row row;
        row.id = (full_id.size() >= 8) ? full_id.substr(0, 8) : full_id;
        if (meta && meta->lifetime == "persistent") {
            row.type = "pinned";
        } else if (meta && meta->lifetime == "temporary") {
            row.type = "temp";
        } else {
            row.type = "-";
        }
        row.state = mount_state_name(record.mount_state);
        row.mount_point = (meta && !meta->mount_point.empty()) ? meta->mount_point : "-";
        row.source = (meta && !meta->source.empty()) ? meta->source : "-";
        w_id = (std::max)(w_id, utf8_display_width(row.id));
        w_type = (std::max)(w_type, utf8_display_width(row.type));
        w_state = (std::max)(w_state, utf8_display_width(row.state));
        w_mp = (std::max)(w_mp, utf8_display_width(row.mount_point));
        rows.push_back(std::move(row));
    }
    if (rows.empty()) {
        if (hidden_history > 0) {
            if (plyfs_cli::is_zh()) {
                std::printf("当前没有活跃挂载。（另有 %zu 条历史记录，传 -a/--all 查看）\n", hidden_history);
            } else {
                std::printf("No active mounts. (%zu historical record(s); pass -a/--all to show all)\n", hidden_history);
            }
        } else {
            std::printf("%s\n", plyfs_cli::is_zh() ? "当前没有活跃挂载。" : "No active mounts.");
        }
        return;
    }
    print_padded_col("ID", w_id);
    print_padded_col("TYPE", w_type);
    print_padded_col("STATE", w_state);
    print_padded_col("MOUNTPOINT", w_mp);
    std::fputs("SOURCE\n", stdout);
    for (const auto &row : rows) {
        print_padded_col(row.id, w_id);
        print_padded_col(row.type, w_type);
        print_padded_col(row.state, w_state);
        print_padded_col(row.mount_point, w_mp);
        std::printf("%s\n", row.source.c_str());
    }
}

void print_human_list(const fastfs::manager::ProductManagerListResult &result)
{
    const auto metas = load_active_mounts_meta();
    std::printf("manager_state: %u\n", result.list_reply.manager_state);
    std::printf("manager: %s\n", result.manager_started ? "started" : "reused");
    std::printf("record_count: %u\n", result.list_reply.record_count);
    for (size_t index = 0; index != result.records.size(); ++index) {
        const auto &record = result.records[index];
        const std::string mount_id = optional_runtime_id_hex(
            record.mount_id_valid, record.mount_id);
        const std::string worker_id = optional_runtime_id_hex(
            record.worker_id_valid, record.worker_id);
        const ActiveMountMetaEntry *meta = find_active_meta_by_id(metas, mount_id);
        std::printf(
            "record[%zu]: mount_id=%s mount_state=%s lifetime=%s "
            "source=\"%s\" mount_point=\"%s\" observation=%s "
            "worker_id=%s worker_state=%s worker_observed=%s worker_phase=%u worker_status=%u "
            "registration_valid=%s process_id=%u\n",
            index,
            mount_id.c_str(),
            mount_state_name(record.mount_state),
            (meta && !meta->lifetime.empty()) ? meta->lifetime.c_str() : "unknown",
            meta ? meta->source.c_str() : "",
            meta ? meta->mount_point.c_str() : "",
            observation_name(record.observation),
            worker_id.c_str(),
            worker_observed(record) ? fastfs::worker::worker_state_name(record.worker_state) : "not_observed",
            worker_observed(record) ? "true" : "false",
            record.worker_phase,
            record.worker_status,
            record.registration_valid != 0 ? "true" : "false",
            record.process_id);
    }
}

void print_json_list(const fastfs::manager::ProductManagerListResult &result)
{
    const auto metas = load_active_mounts_meta();
    std::printf(
        "{\"ok\":true,\"command\":\"list\",\"manager_state\":%u,"
        "\"manager\":\"%s\",\"record_count\":%u,\"records\":[",
        result.list_reply.manager_state,
        result.manager_started ? "started" : "reused",
        result.list_reply.record_count);
    for (size_t index = 0; index != result.records.size(); ++index) {
        if (index != 0) std::putchar(',');
        const auto &record = result.records[index];
        const std::string mount_id = optional_runtime_id_hex(
            record.mount_id_valid, record.mount_id);
        const std::string worker_id = optional_runtime_id_hex(
            record.worker_id_valid, record.worker_id);
        const std::string view_id = optional_runtime_id_hex(
            record.view_id_valid, record.view_id);
        const std::string generation_id = optional_runtime_id_hex(
            record.generation_id_valid, record.generation_id);
        const ActiveMountMetaEntry *meta = find_active_meta_by_id(metas, mount_id);
        std::printf(
            "{\"mount_id\":\"%s\",\"mount_state\":\"%s\","
            "\"lifetime\":\"%s\",\"source\":\"%s\",\"mount_point\":\"%s\","
            "\"observation\":\"%s\",\"worker_id\":\"%s\","
            "\"worker_state\":\"%s\",\"worker_observed\":%s,\"worker_phase\":%u,"
            "\"worker_status\":%u,\"registration_valid\":%s,"
            "\"process_id\":%u,\"view_id\":\"%s\","
            "\"generation_id\":\"%s\"}",
            json_escape(mount_id).c_str(),
            mount_state_name(record.mount_state),
            json_escape((meta && !meta->lifetime.empty()) ? meta->lifetime : "unknown").c_str(),
            json_escape(meta ? meta->source : "").c_str(),
            json_escape(meta ? meta->mount_point : "").c_str(),
            observation_name(record.observation),
            json_escape(worker_id).c_str(),
            fastfs::worker::worker_state_name(record.worker_state),
            worker_observed(record) ? "true" : "false",
            record.worker_phase,
            record.worker_status,
            record.registration_valid != 0 ? "true" : "false",
            record.process_id,
            json_escape(view_id).c_str(),
            json_escape(generation_id).c_str());
    }
    std::printf("]}\n");
}

int run_list(int argc, wchar_t **argv)
{
    bool json = false;
    bool verbose = false;
    bool include_all = false;
    for (int index = 0; index < argc; ++index) {
        if (plyfs_cli::is_help_flag(argv[index])) {
            print_subcommand_help(stdout, L"list");
            return static_cast<int>(ExitCode::Ok);
        }
        if (plyfs_cli::is_json_flag(argv[index])) {
            json = true;
            continue;
        }
        if (kIsPlyfs &&
            (std::wcscmp(argv[index], L"-v") == 0 ||
             std::wcscmp(argv[index], L"--verbose") == 0)) {
            verbose = true;
            continue;
        }
        if (kIsPlyfs &&
            (std::wcscmp(argv[index], L"-a") == 0 ||
             std::wcscmp(argv[index], L"--all") == 0)) {
            include_all = true;
            continue;
        }
        std::fprintf(stderr, plyfs_cli::is_zh() ? "%s: list 参数无效\n" : "%s: list invalid arguments\n", kCliName);
        print_usage(stderr);
        return static_cast<int>(ExitCode::Usage);
    }

    fastfs::manager::ProductManagerListConfig config;
    config.manager_namespace_suffix = g_test_manager_namespace;
    fastfs::manager::ProductManagerListResult result;
    std::string error;
    if (!fastfs::manager::list_product_manager_entry(config, &result, &error)) {
        return print_list_error(json, error);
    }
    if (json) {
        print_json_list(result);
    } else if (kIsPlyfs && !verbose) {
        print_plyfs_table_list(result, include_all);
    } else {
        print_human_list(result);
    }
    return static_cast<int>(ExitCode::Ok);
}

int print_control_error(const char *command,
                        const std::string &mount_id,
                        bool json,
                        const std::string &message)
{
    const std::string safe_command = json_escape(command == nullptr ? "" : command);
    const std::string safe_mount_id = json_escape(mount_id);
    const std::string safe_message = json_escape(
        message.empty() ? "manager rejected" : message);
    if (json) {
        std::printf(
            "{\"ok\":false,\"command\":\"%s\","
            "\"error\":\"manager_rejected\",\"mount_id\":\"%s\","
            "\"message\":\"%s\"}\n",
            safe_command.c_str(),
            safe_mount_id.c_str(),
            safe_message.c_str());
    }
    std::fprintf(stderr,
                 "%s: %s rejected mount_id='%s': %s\n",
                 kCliName,
                 command == nullptr ? "control" : command,
                 mount_id.c_str(),
                 message.empty() ? "manager rejected" : message.c_str());
    return static_cast<int>(ExitCode::ManagerRejected);
}

void print_human_status(const std::string &mount_id,
                        const fastfs::manager::ProductManagerMountControlResult &result)
{
    const auto &reply = result.status_reply;
    const auto &record = reply.record;
    std::printf("mount_id: %s\n", mount_id.c_str());
    std::printf("mount_state: %s\n", mount_state_name(record.mount_state));
    std::printf("observation: %s\n", observation_name(record.observation));
    std::printf("worker_state: %s\n",
                worker_observed(record) ? fastfs::worker::worker_state_name(record.worker_state) : "not_observed");
    std::printf("worker_observed: %s\n", worker_observed(record) ? "true" : "false");
    std::printf("worker_phase: %u\n", record.worker_phase);
    std::printf("worker_status: %u\n", record.worker_status);
    std::printf("registration_valid: %s\n",
                record.registration_valid != 0 ? "true" : "false");
    std::printf("view_id: %s\n",
                optional_runtime_id_hex(record.view_id_valid,
                                        record.view_id).c_str());
    std::printf("generation_id: %s\n",
                optional_runtime_id_hex(record.generation_id_valid,
                                        record.generation_id).c_str());
    std::printf("manager_state: %u\n", reply.manager_state);
    std::printf("manager: %s\n", result.manager_started ? "started" : "reused");
}

void print_json_status(const std::string &mount_id,
                       const fastfs::manager::ProductManagerMountControlResult &result)
{
    const auto &reply = result.status_reply;
    const auto &record = reply.record;
    const std::string view_id = optional_runtime_id_hex(record.view_id_valid,
                                                        record.view_id);
    const std::string generation_id =
        optional_runtime_id_hex(record.generation_id_valid,
                                record.generation_id);
    std::printf(
        "{\"ok\":true,\"command\":\"status\",\"mount_id\":\"%s\","
        "\"mount_state\":\"%s\",\"observation\":\"%s\","
        "\"worker_state\":\"%s\",\"worker_observed\":%s,\"worker_phase\":%u,"
        "\"worker_status\":%u,\"registration_valid\":%s,"
        "\"view_id\":\"%s\",\"generation_id\":\"%s\","
        "\"manager_state\":%u,\"manager\":\"%s\"}\n",
        json_escape(mount_id).c_str(),
        mount_state_name(record.mount_state),
        observation_name(record.observation),
        fastfs::worker::worker_state_name(record.worker_state),
        worker_observed(record) ? "true" : "false",
        record.worker_phase,
        record.worker_status,
        record.registration_valid != 0 ? "true" : "false",
        view_id.c_str(),
        generation_id.c_str(),
        reply.manager_state,
        result.manager_started ? "started" : "reused");
}

void print_human_unmount(const std::string &mount_id,
                         const fastfs::manager::ProductManagerMountControlResult &result)
{
    const auto &reply = result.unmount_reply;
    std::printf("mount_id: %s\n", mount_id.c_str());
    std::printf("mount_state: %s\n", mount_state_name(reply.mount_state));
    std::printf("manager_state: %u\n", reply.manager_state);
    std::printf("manager: %s\n", result.manager_started ? "started" : "reused");
}

void print_json_unmount(const std::string &mount_id,
                        const fastfs::manager::ProductManagerMountControlResult &result)
{
    const auto &reply = result.unmount_reply;
    std::printf(
        "{\"ok\":true,\"command\":\"unmount\",\"mount_id\":\"%s\","
        "\"mount_state\":\"%s\",\"manager_state\":%u,"
        "\"manager\":\"%s\"}\n",
        json_escape(mount_id).c_str(),
        mount_state_name(reply.mount_state),
        reply.manager_state,
        result.manager_started ? "started" : "reused");
}

int run_mount_control(const char *command, int argc, wchar_t **argv)
{
    bool json = false;
    bool unmount_all = false;
    bool temporary_only = false;
    bool force_unmount = false;
    std::wstring dump_to_dir;
    std::wstring mount_id_text;
    std::wstring operation_id_text;
    bool have_operation_id = false;
    const bool is_unmount = (command != nullptr && std::strcmp(command, "unmount") == 0);
    for (int index = 0; index < argc; ++index) {
        if (plyfs_cli::is_help_flag(argv[index])) {
            print_subcommand_help(
                stdout,
                (command != nullptr && std::strcmp(command, "status") == 0)
                    ? L"status"
                    : L"unmount");
            return static_cast<int>(ExitCode::Ok);
        }
        if (plyfs_cli::is_json_flag(argv[index])) {
            json = true;
            continue;
        }
        if (is_unmount && kIsPlyfs &&
            (std::wcscmp(argv[index], L"--all") == 0 ||
             std::wcscmp(argv[index], L"-a") == 0 ||
             std::wcscmp(argv[index], L"--all-matches") == 0)) {
            unmount_all = true;
            continue;
        }
        if (is_unmount && kIsPlyfs &&
            std::wcscmp(argv[index], L"--temporary-only") == 0) {
            temporary_only = true;
            continue;
        }
        if (is_unmount &&
            (std::wcscmp(argv[index], L"-f") == 0 || std::wcscmp(argv[index], L"--force") == 0)) {
            force_unmount = true;
            continue;
        }
        if (is_unmount && std::wcscmp(argv[index], L"--dump-to") == 0) {
            if (index + 1 >= argc || argv[index + 1][0] == L'\0') {
                std::fprintf(stderr,
                             plyfs_cli::is_zh()
                                 ? "%s: unmount --dump-to 需要指定导出目录\n"
                                 : "%s: unmount --dump-to requires a destination directory\n",
                             kCliName);
                return static_cast<int>(ExitCode::Usage);
            }
            dump_to_dir = argv[++index];
            continue;
        }
        if (is_unmount &&
            std::wcscmp(argv[index], L"--operation-id") == 0) {
            if (have_operation_id || index + 1 >= argc) {
                std::fprintf(stderr,
                             "%s: unmount --operation-id 需要且只接受一个 ID\n",
                             kCliName);
                print_usage(stderr);
                return static_cast<int>(ExitCode::Usage);
            }
            have_operation_id = true;
            operation_id_text = argv[++index];
            continue;
        }
        if (mount_id_text.empty()) {
            mount_id_text = argv[index];
            continue;
        }
        std::fprintf(stderr, plyfs_cli::is_zh() ? "%s: %s 参数无效\n" : "%s: %s invalid arguments\n", kCliName, command);
        print_usage(stderr);
        return static_cast<int>(ExitCode::Usage);
    }
    if (temporary_only && !unmount_all) {
        std::fprintf(stderr, "%s: --temporary-only 必须与 unmount --all 一起使用\n", kCliName);
        return static_cast<int>(ExitCode::Usage);
    }
    if (unmount_all) {
        if (have_operation_id || !dump_to_dir.empty()) {
            std::fprintf(stderr,
                         plyfs_cli::is_zh()
                             ? "%s: unmount --all 不能同时指定 --operation-id 或 --dump-to\n"
                             : "%s: unmount --all cannot be combined with --operation-id or --dump-to\n",
                         kCliName);
            return static_cast<int>(ExitCode::Usage);
        }
        fastfs::manager::ProductManagerListConfig list_cfg;
        list_cfg.manager_namespace_suffix = g_test_manager_namespace;
        fastfs::manager::ProductManagerListResult list_res;
        std::string list_err;
        if (!fastfs::manager::list_product_manager_entry(list_cfg, &list_res, &list_err)) {
            return print_list_error(json, list_err);
        }
        const bool has_target_filter = !mount_id_text.empty();
        const auto metas = (temporary_only || has_target_filter)
            ? load_active_mounts_meta()
            : std::vector<ActiveMountMetaEntry>{};
        std::vector<std::string> allowed_ids;
        std::string target_utf8_filter;
        if (has_target_filter) {
            (void)to_utf8(mount_id_text, &target_utf8_filter);
            std::vector<plyfs::ux::ActiveMountEntry> ux_entries;
            ux_entries.reserve(metas.size());
            for (const auto &e : metas) {
                ux_entries.push_back({e.mount_id, e.request_key, e.state, e.lifetime, e.source, e.mount_point});
            }
            const auto matched = plyfs::ux::find_matching_mounts(ux_entries, target_utf8_filter);
            for (const auto &m : matched) {
                allowed_ids.push_back(m.mount_id);
            }
            if (allowed_ids.empty()) {
                if (json) {
                    std::printf("{\"ok\":false,\"command\":\"unmount\",\"all\":true,\"target\":\"%s\",\"error\":\"no_matching_mount\"}\n",
                                json_escape(target_utf8_filter).c_str());
                } else {
                    std::fprintf(stderr,
                                 plyfs_cli::is_zh()
                                     ? "%s: unmount --all 未找到匹配的活跃挂载：%s\n"
                                     : "%s: unmount --all found no matching active mounts for: %s\n",
                                 kCliName, target_utf8_filter.c_str());
                }
                return static_cast<int>(ExitCode::Usage);
            }
        }
        size_t total = 0;
        size_t failed = 0;
        if (json) {
            if (has_target_filter) {
                std::printf("{\"ok\":true,\"command\":\"unmount\",\"all\":true,\"target\":\"%s\",\"temporary_only\":%s,\"results\":[",
                            json_escape(target_utf8_filter).c_str(),
                            temporary_only ? "true" : "false");
            } else {
                std::printf("{\"ok\":true,\"command\":\"unmount\",\"all\":true,\"temporary_only\":%s,\"results\":[",
                            temporary_only ? "true" : "false");
            }
        }
        for (const auto &rec : list_res.records) {
            if (!rec.mount_id_valid) continue;
            if (rec.mount_state == FASTFS_MOUNT_STATE_STOPPED ||
                rec.mount_state == FASTFS_MOUNT_STATE_FAILED) {
                continue;
            }
            const std::string id_hex = runtime_id_hex(rec.mount_id);
            if (has_target_filter &&
                std::find(allowed_ids.begin(), allowed_ids.end(), id_hex) == allowed_ids.end()) {
                continue;
            }
            const ActiveMountMetaEntry *meta =
                (temporary_only || has_target_filter) ? find_active_meta_by_id(metas, id_hex) : nullptr;
            if (temporary_only && meta != nullptr && meta->lifetime == "persistent") {
                continue;
            }
            fastfs::manager::ProductManagerMountControlConfig ucfg;
            ucfg.manager_namespace_suffix = g_test_manager_namespace;
            ucfg.mount_id = rec.mount_id;
            fastfs::manager::ProductManagerMountControlResult ures;
            std::string uerr;
            const bool ok = fastfs::manager::unmount_product_manager_entry(ucfg, &ures, &uerr);
            if (!ok) {
                ++failed;
            } else if (meta != nullptr && !meta->mount_point.empty()) {
                std::wstring mp_w;
                if (fastfs::worker::utf8_to_wide(meta->mount_point, &mp_w)) {
                    plyfs::adjacent::cleanup_tracked_adjacent_mount(mp_w);
                }
            }
            if (json) {
                if (total != 0) std::putchar(',');
                std::printf("{\"mount_id\":\"%s\",\"mount_point\":\"%s\",\"ok\":%s,\"mount_state\":\"%s\",\"message\":\"%s\"}",
                            id_hex.c_str(),
                            json_escape(meta ? meta->mount_point : "").c_str(),
                            ok ? "true" : "false",
                            ok ? mount_state_name(ures.unmount_reply.mount_state) : "failed",
                            json_escape(uerr).c_str());
            } else if (ok) {
                if (meta != nullptr && !meta->mount_point.empty()) {
                    std::printf("unmounted: %s (%s) -> %s\n", id_hex.c_str(),
                                mount_state_name(ures.unmount_reply.mount_state),
                                meta->mount_point.c_str());
                } else {
                    std::printf("unmounted: %s (%s)\n", id_hex.c_str(),
                                mount_state_name(ures.unmount_reply.mount_state));
                }
            } else {
                std::fprintf(stderr, "%s: unmount failed mount_id='%s': %s\n",
                             kCliName, id_hex.c_str(), uerr.c_str());
            }
            ++total;
        }
        if (json) {
            std::printf("],\"total\":%zu,\"failed\":%zu}\n", total, failed);
        } else if (total == 0) {
            std::printf("%s\n", plyfs_cli::is_zh() ? "当前没有活跃挂载。" : "No active mounts.");
        }
        if (failed == 0) {
            plyfs::adjacent::cleanup_tracked_adjacent_mount(has_target_filter ? mount_id_text : std::wstring{});
        }
        return failed == 0 ? static_cast<int>(ExitCode::Ok) : static_cast<int>(ExitCode::ManagerRejected);
    }
    if (mount_id_text.empty()) {
        std::fprintf(stderr, plyfs_cli::is_zh() ? "%s: %s 缺少 mount-id\n" : "%s: %s missing mount-id\n", kCliName, command);
        print_usage(stderr);
        return static_cast<int>(ExitCode::Usage);
    }

    fastfs_mount_id mount_id{};
    std::string mount_id_utf8;
    if (parse_mount_id(mount_id_text, &mount_id)) {
        if (!to_utf8(mount_id_text, &mount_id_utf8)) {
            std::fprintf(stderr, "%s: %s mount-id UTF-8 编码失败\n", kCliName, command);
            return static_cast<int>(ExitCode::Usage);
        }
    } else if (kIsPlyfs) {
        // 触发一次 live list 同步 active-mounts.v1.tsv，再按挂载点 / 源文件 / 短 ID 前缀解析
        fastfs::manager::ProductManagerListConfig list_cfg;
        list_cfg.manager_namespace_suffix = g_test_manager_namespace;
        fastfs::manager::ProductManagerListResult list_res;
        std::string list_err;
        (void)fastfs::manager::list_product_manager_entry(list_cfg, &list_res, &list_err);
        const auto metas = load_active_mounts_meta();
        const std::wstring target_path_norm = normalize_match_path_lower(mount_id_text);
        std::string target_utf8;
        (void)to_utf8(mount_id_text, &target_utf8);
        std::string target_lower = target_utf8;
        for (char &c : target_lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));

        std::vector<std::string> matches;
        for (const auto &e : metas) {
            std::wstring mp_w, src_w;
            (void)fastfs::worker::utf8_to_wide(e.mount_point, &mp_w);
            (void)fastfs::worker::utf8_to_wide(e.source, &src_w);
            const bool mp_hit = !mp_w.empty() && normalize_match_path_lower(mp_w) == target_path_norm;
            const bool src_hit = !src_w.empty() && normalize_match_path_lower(src_w) == target_path_norm;
            const bool prefix_hit = target_lower.size() >= 6 && target_lower.size() <= 32 &&
                                    e.mount_id.rfind(target_lower, 0) == 0;
            if (mp_hit || src_hit || prefix_hit) {
                matches.push_back(e.mount_id);
            }
        }
        if (matches.size() == 1) {
            std::wstring resolved_w;
            if (fastfs::worker::utf8_to_wide(matches[0], &resolved_w) &&
                parse_mount_id(resolved_w, &mount_id)) {
                mount_id_utf8 = matches[0];
            }
        } else if (matches.size() > 1) {
            std::vector<plyfs::ux::ActiveMountEntry> matched_entries;
            matched_entries.reserve(matches.size());
            for (const auto &mid : matches) {
                if (const auto *m = find_active_meta_by_id(metas, mid)) {
                    matched_entries.push_back({m->mount_id, m->request_key, m->state, m->lifetime, m->source, m->mount_point});
                } else {
                    matched_entries.push_back({mid, "", 0, "temporary", "", ""});
                }
            }
            if (json) {
                std::printf("{\"ok\":false,\"command\":\"%s\",\"error\":\"multiple_matches\",\"count\":%zu,\"matches\":[",
                            command, matched_entries.size());
                for (size_t i = 0; i < matched_entries.size(); ++i) {
                    const auto &m = matched_entries[i];
                    if (i != 0) std::putchar(',');
                    std::printf("{\"mount_id\":\"%s\",\"short_id\":\"%s\",\"lifetime\":\"%s\",\"mount_point\":\"%s\",\"source\":\"%s\"}",
                                json_escape(m.mount_id).c_str(),
                                json_escape(plyfs::ux::short_mount_id(m.mount_id)).c_str(),
                                json_escape(m.lifetime).c_str(),
                                json_escape(m.mount_point).c_str(),
                                json_escape(m.source).c_str());
                }
                std::printf("]}\n");
            } else {
                const std::string formatted = plyfs::ux::format_multi_match_cli_error(
                    kCliName, command, target_utf8, matched_entries, plyfs_cli::is_zh());
                std::fputs(formatted.c_str(), stderr);
            }
            return static_cast<int>(ExitCode::Usage);
        }
        if (mount_id_utf8.empty()) {
            std::fprintf(stderr,
                         plyfs_cli::is_zh()
                             ? "%s: %s 未找到匹配的挂载（支持 32 位/短前缀 mount-id、挂载目录或源文件路径）\n"
                             : "%s: %s no matching mount found (accepts full/short mount-id, mount point, or source path)\n",
                         kCliName, command);
            return static_cast<int>(ExitCode::Usage);
        }
    } else {
        std::fprintf(stderr,
                     "%s: %s mount-id 必须是非零的 32 个十六进制字符\n",
                     kCliName, command);
        print_usage(stderr);
        return static_cast<int>(ExitCode::Usage);
    }

    fastfs::manager::ProductManagerMountControlConfig config;
    config.manager_namespace_suffix = g_test_manager_namespace;
    config.mount_id = mount_id;
    if (have_operation_id) {
        std::string operation_id_utf8;
        if (!to_utf8(operation_id_text, &operation_id_utf8)) {
            std::fprintf(stderr,
                         "%s: unmount operation-id UTF-8 编码失败\n",
                         kCliName);
            return static_cast<int>(ExitCode::Usage);
        }
        std::string parse_error;
        if (!fastfs::manager::parse_caller_mount_operation_id(
                operation_id_utf8, &config.operation_id, &parse_error)) {
            std::fprintf(stderr,
                         "%s: unmount operation-id 无效: %s\n",
                         kCliName,
                         parse_error.empty() ? "必须是 32 位十六进制字符"
                                             : parse_error.c_str());
            return static_cast<int>(ExitCode::Usage);
        }
    }
    std::wstring pre_unmount_mp_w;
    std::wstring pre_unmount_src_w;
    std::string pre_unmount_src_u8;
    std::string pre_unmount_mp_u8;
    if (is_unmount) {
        if (const auto *meta = find_active_meta_by_id(load_active_mounts_meta(), mount_id_utf8)) {
            pre_unmount_src_u8 = meta->source;
            pre_unmount_mp_u8 = meta->mount_point;
            (void)fastfs::worker::utf8_to_wide(meta->mount_point, &pre_unmount_mp_w);
            (void)fastfs::worker::utf8_to_wide(meta->source, &pre_unmount_src_w);
        }
        const bool is_ram = plyfs::unmount_dump::is_ram_backed_hint(
            pre_unmount_src_u8, {}, pre_unmount_mp_u8);
        const bool interactive_tty = (_isatty(_fileno(stdin)) != 0);
        std::string prompted_dump_dir;
        const auto action = plyfs::unmount_dump::decide_ramdisk_unmount_action(
            is_ram, force_unmount, !dump_to_dir.empty(),
            interactive_tty && !json, std::cin, std::cerr,
            &prompted_dump_dir, plyfs_cli::is_zh());
        if (action == plyfs::unmount_dump::RamdiskUnmountAction::Cancel) {
            if (json) {
                std::printf("{\"ok\":false,\"command\":\"unmount\",\"mount_id\":\"%s\",\"error\":\"ramdisk_unmount_cancelled\"}\n",
                            json_escape(mount_id_utf8).c_str());
            }
            return static_cast<int>(ExitCode::Usage);
        }
        if (action == plyfs::unmount_dump::RamdiskUnmountAction::DumpAndProceed) {
            if (dump_to_dir.empty() && !prompted_dump_dir.empty()) {
                (void)fastfs::worker::utf8_to_wide(prompted_dump_dir, &dump_to_dir);
            }
            const std::filesystem::path src_dir = !pre_unmount_mp_w.empty()
                ? std::filesystem::path(pre_unmount_mp_w)
                : std::filesystem::path(mount_id_text);
            const auto dump_res = plyfs::unmount_dump::dump_mount_directory(
                src_dir, std::filesystem::path(dump_to_dir));
            if (!dump_res.ok) {
                if (json) {
                    std::printf("{\"ok\":false,\"command\":\"unmount\",\"mount_id\":\"%s\",\"error\":\"%s\"}\n",
                                json_escape(mount_id_utf8).c_str(),
                                json_escape(dump_res.error).c_str());
                } else {
                    std::fprintf(stderr, "%s: unmount --dump-to failed (mount kept intact): %s\n",
                                 kCliName, dump_res.error.c_str());
                }
                return static_cast<int>(ExitCode::ManagerRejected);
            }
            if (!json) {
                std::printf(
                    plyfs_cli::is_zh()
                        ? "已将挂载内容导出至 %ls（文件=%llu 目录=%llu 字节=%llu）\n"
                        : "Dumped mount contents to %ls (files=%llu dirs=%llu bytes=%llu)\n",
                    dump_to_dir.c_str(),
                    static_cast<unsigned long long>(dump_res.files_copied),
                    static_cast<unsigned long long>(dump_res.dirs_created),
                    static_cast<unsigned long long>(dump_res.bytes_copied));
            }
#ifdef PLYFS_CLI_BRAND
            append_unmount_history_entry_cli(
                pre_unmount_src_w, pre_unmount_mp_w, dump_to_dir,
                is_ram ? "ram-dump" : "dump",
                "plyfs mount \"" + wide_to_utf8_cli(dump_to_dir) + "\"");
#endif
        }
    }
    fastfs::manager::ProductManagerMountControlResult result;
    std::string error;
    const bool succeeded = std::strcmp(command, "status") == 0
        ? fastfs::manager::status_product_manager_entry(config, &result, &error)
        : fastfs::manager::unmount_product_manager_entry(config, &result, &error);
    if (!succeeded) {
        return print_control_error(command, mount_id_utf8, json, error);
    }
    if (std::strcmp(command, "status") == 0) {
        if (json) {
            print_json_status(mount_id_utf8, result);
        } else {
            print_human_status(mount_id_utf8, result);
        }
    } else {
        // 若该挂载点是由「挂载到旁边」自动创建的空目录，卸载后自动安全清理（非空目录不删）
        if (!pre_unmount_mp_w.empty()) {
            plyfs::adjacent::cleanup_tracked_adjacent_mount(pre_unmount_mp_w);
        }
        if (!mount_id_text.empty()) {
            plyfs::adjacent::cleanup_tracked_adjacent_mount(mount_id_text);
        }
        if (json) {
            print_json_unmount(mount_id_utf8, result);
        } else {
            print_human_unmount(mount_id_utf8, result);
        }
    }
    return static_cast<int>(ExitCode::Ok);
}

int run_operation_status(int argc, wchar_t **argv)
{
    bool json = false;
    bool have_operation_id = false;
    std::wstring operation_id_text;
    for (int index = 0; index < argc; ++index) {
        if (plyfs_cli::is_help_flag(argv[index])) {
            print_subcommand_help(stdout, L"status");
            return static_cast<int>(ExitCode::Ok);
        }
        if (plyfs_cli::is_json_flag(argv[index])) {
            json = true;
            continue;
        }
        if (std::wcscmp(argv[index], L"--operation-id") == 0) {
            if (have_operation_id || index + 1 >= argc) {
                std::fprintf(stderr,
                             PLYFS_CLI_PREFIX "status --operation-id 需要且只接受一个 ID\n");
                print_usage(stderr);
                return static_cast<int>(ExitCode::Usage);
            }
            have_operation_id = true;
            operation_id_text = argv[++index];
            continue;
        }
        std::fprintf(stderr,
                     PLYFS_CLI_PREFIX "operation-id status 不接受额外位置参数\n");
        print_usage(stderr);
        return static_cast<int>(ExitCode::Usage);
    }
    if (!have_operation_id || operation_id_text.empty()) {
        std::fprintf(stderr,
                     PLYFS_CLI_PREFIX "status 缺少 --operation-id <32-hex>\n");
        print_usage(stderr);
        return static_cast<int>(ExitCode::Usage);
    }

    std::string operation_id_utf8;
    fastfs_runtime_id operation_id{};
    std::string parse_error;
    if (!to_utf8(operation_id_text, &operation_id_utf8) ||
        !fastfs::manager::parse_caller_mount_operation_id(
            operation_id_utf8, &operation_id, &parse_error)) {
        std::fprintf(stderr,
                     PLYFS_CLI_PREFIX "operation-id 必须是非零的 32 个十六进制字符\n");
        print_usage(stderr);
        return static_cast<int>(ExitCode::Usage);
    }

    fastfs::manager::ProductManagerOperationStatusConfig config;
    config.manager_namespace_suffix = g_test_manager_namespace;
    config.operation_id = operation_id;
    fastfs::manager::ProductManagerOperationStatusResult result;
    std::string error;
    if (!fastfs::manager::operation_status_product_manager_entry(
            config, &result, &error)) {
        const bool not_found = result.status_reply.status == FASTFS_STATUS_NOT_FOUND;
        const bool no_remote_reply =
            result.status_reply.status == FASTFS_STATUS_OK &&
            result.status_reply.operation_state == 0 &&
            result.status_reply.journal_revision == 0 &&
            result.status_reply.target_revision == 0;
        const char *error_code = not_found ? "operation_not_found" :
            (no_remote_reply ? "operation_status_unavailable" :
             (result.status_reply.status == FASTFS_STATUS_UNSUPPORTED
                  ? "unsupported" : "manager_rejected"));
        const std::string message = not_found
            ? "persistent operation not found"
            : (error.empty() ? "operation STATUS failed" : error);
        if (json) {
            std::printf(
                "{\"ok\":false,\"command\":\"status\","
                "\"error\":\"%s\",\"operation_id\":\"%s\","
                "\"message\":\"%s\"}\n",
                error_code,
                fastfs::manager::caller_mount_operation_id_hex(
                    operation_id).c_str(),
                json_escape(message).c_str());
        }
        std::fprintf(stderr, PLYFS_CLI_PREFIX "operation STATUS failed: %s\n",
                     message.c_str());
        return static_cast<int>(ExitCode::ManagerRejected);
    }

    const auto &reply = result.status_reply;
    const std::string persistent_mount_id = runtime_id_hex(reply.mount_id);
    const std::string operation_id_hex =
        fastfs::manager::caller_mount_operation_id_hex(operation_id);
    if (json) {
        std::printf(
            "{\"ok\":true,\"command\":\"status\","
            "\"operation_id\":\"%s\",\"operation_state\":\"%s\","
            "\"journal_revision\":%llu,\"target_revision\":%llu,"
            "\"persistent_mount_id\":\"%s\",\"manager_state\":%u,"
            "\"manager\":\"%s\"}\n",
            operation_id_hex.c_str(), operation_state_name(reply.operation_state),
            static_cast<unsigned long long>(reply.journal_revision),
            static_cast<unsigned long long>(reply.target_revision),
            persistent_mount_id.c_str(), reply.manager_state,
            result.manager_started ? "started" : "reused");
    } else {
        std::printf("operation_id: %s\n", operation_id_hex.c_str());
        std::printf("operation_state: %s\n",
                    operation_state_name(reply.operation_state));
        std::printf("journal_revision: %llu\n",
                    static_cast<unsigned long long>(reply.journal_revision));
        std::printf("target_revision: %llu\n",
                    static_cast<unsigned long long>(reply.target_revision));
        std::printf("persistent_mount_id: %s\n", persistent_mount_id.c_str());
        std::printf("manager_state: %u\n", reply.manager_state);
        std::printf("manager: %s\n",
                    result.manager_started ? "started" : "reused");
    }
    return static_cast<int>(ExitCode::Ok);
}

int run_operation_cancel(int argc, wchar_t **argv)
{
    bool json = false;
    bool have_operation_id = false;
    std::wstring operation_id_text;
    for (int index = 0; index < argc; ++index) {
        if (plyfs_cli::is_help_flag(argv[index])) {
            print_subcommand_help(stdout, L"cancel");
            return static_cast<int>(ExitCode::Ok);
        }
        if (plyfs_cli::is_json_flag(argv[index])) { json = true; continue; }
        if (std::wcscmp(argv[index], L"--operation-id") == 0) {
            if (have_operation_id || index + 1 >= argc) {
                std::fprintf(stderr, PLYFS_CLI_PREFIX "cancel --operation-id 需要且只接受一个 ID\n");
                print_usage(stderr);
                return static_cast<int>(ExitCode::Usage);
            }
            have_operation_id = true;
            operation_id_text = argv[++index];
            continue;
        }
        std::fprintf(stderr, PLYFS_CLI_PREFIX "cancel 不接受额外位置参数\n");
        print_usage(stderr);
        return static_cast<int>(ExitCode::Usage);
    }
    if (!have_operation_id || operation_id_text.empty()) {
        std::fprintf(stderr, PLYFS_CLI_PREFIX "cancel 缺少 --operation-id <32-hex>\n");
        print_usage(stderr);
        return static_cast<int>(ExitCode::Usage);
    }
    std::string operation_id_utf8;
    fastfs_runtime_id operation_id{};
    std::string parse_error;
    if (!to_utf8(operation_id_text, &operation_id_utf8) ||
        !fastfs::manager::parse_caller_mount_operation_id(operation_id_utf8,
                                                          &operation_id,
                                                          &parse_error)) {
        std::fprintf(stderr, PLYFS_CLI_PREFIX "operation-id 必须是非零的 32 个十六进制字符\n");
        print_usage(stderr);
        return static_cast<int>(ExitCode::Usage);
    }
    fastfs::manager::ProductManagerOperationCancelConfig config;
    config.manager_namespace_suffix = g_test_manager_namespace;
    config.operation_id = operation_id;
    fastfs::manager::ProductManagerOperationCancelResult result;
    std::string error;
    const bool ok = fastfs::manager::operation_cancel_product_manager_entry(
        config, &result, &error);
    const auto &reply = result.cancel_reply;
    const std::string id = fastfs::manager::caller_mount_operation_id_hex(operation_id);
    const bool busy = reply.status == FASTFS_STATUS_BUSY;
    const bool not_found = reply.status == FASTFS_STATUS_NOT_FOUND;
    const bool uncertain = result.cancel_request_attempted &&
        (reply.status == FASTFS_STATUS_IO ||
        reply.status == FASTFS_STATUS_INTERNAL ||
        reply.status == FASTFS_STATUS_PROTOCOL ||
        (reply.status == FASTFS_STATUS_OK && reply.operation_state == 0));
    if (!ok) {
        const char *code = busy ? "busy" : not_found ? "operation_not_found" :
                           uncertain ? "outcome_unknown" :
                           !result.cancel_request_attempted ? "cancel_not_sent" :
                                                              "manager_rejected";
        const std::string message = uncertain
            ? "CANCEL outcome is unknown; reconcile with operation STATUS"
            : (error.empty() ? (busy ? "operation is no longer cancellable" :
                                not_found ? "persistent operation not found" :
                                            "operation CANCEL rejected") : error);
        if (json) std::printf("{\"ok\":false,\"command\":\"cancel\",\"error\":\"%s\",\"operation_id\":\"%s\",\"message\":\"%s\"}\n", code, id.c_str(), json_escape(message).c_str());
        std::fprintf(stderr, PLYFS_CLI_PREFIX "operation CANCEL %s: %s\n", uncertain ? "outcome unknown" : "failed", message.c_str());
        return static_cast<int>(ExitCode::ManagerRejected);
    }
    if (json) std::printf("{\"ok\":true,\"command\":\"cancel\",\"operation_id\":\"%s\",\"operation_state\":\"cancelled\",\"journal_revision\":%llu,\"target_revision\":%llu}\n", id.c_str(), static_cast<unsigned long long>(reply.journal_revision), static_cast<unsigned long long>(reply.target_revision));
    else std::printf("operation_id: %s\noperation_state: cancelled\njournal_revision: %llu\ntarget_revision: %llu\n", id.c_str(), static_cast<unsigned long long>(reply.journal_revision), static_cast<unsigned long long>(reply.target_revision));
    return static_cast<int>(ExitCode::Ok);
}

bool probe_optional_driver_dll(const wchar_t *dll_name, bool check_winfsp_dirs) {
    wchar_t buf[MAX_PATH + 1]{};
    if (SearchPathW(nullptr, dll_name, nullptr, MAX_PATH, buf, nullptr) > 0) {
        DWORD attr = GetFileAttributesW(buf);
        if (attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY)) {
            return true;
        }
    }
    wchar_t sys_dir[MAX_PATH + 1]{};
    UINT sys_len = GetSystemDirectoryW(sys_dir, MAX_PATH);
    if (sys_len > 0 && sys_len < MAX_PATH) {
        std::wstring p = std::wstring(sys_dir) + L"\\" + dll_name;
        DWORD attr = GetFileAttributesW(p.c_str());
        if (attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY)) {
            return true;
        }
    }
    (void)check_winfsp_dirs;
    return false;
}

bool is_process_elevated()
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        return false;
    }
    TOKEN_ELEVATION elevation{};
    DWORD ret_len = 0;
    const BOOL ok = GetTokenInformation(
        token, TokenElevation, &elevation, sizeof(elevation), &ret_len);
    CloseHandle(token);
    return ok && elevation.TokenIsElevated != 0;
}

bool run_dism_enable_projfs(DWORD *exit_code)
{
    if (exit_code) *exit_code = ERROR_GEN_FAILURE;
    wchar_t sys_dir[MAX_PATH + 1]{};
    const UINT sys_len = GetSystemDirectoryW(sys_dir, MAX_PATH);
    std::wstring dism_path = (sys_len > 0 && sys_len < MAX_PATH)
        ? (std::wstring(sys_dir) + L"\\dism.exe")
        : L"dism.exe";
    std::wstring cmd = L"\"" + dism_path +
        L"\" /Online /Enable-Feature /FeatureName:Client-ProjFS /NoRestart";
    std::vector<wchar_t> cmd_buf(cmd.begin(), cmd.end());
    cmd_buf.push_back(L'\0');

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(dism_path.c_str(), cmd_buf.data(),
                        nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
        if (exit_code) *exit_code = GetLastError();
        return false;
    }
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 0;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (exit_code) *exit_code = code;
    return code == 0 || code == ERROR_SUCCESS_REBOOT_REQUIRED;
}

struct PlyfsServiceProbe {
    bool registered = false;
    bool running = false;
    DWORD state = 0;
    std::wstring binary_path;
};

std::wstring extract_service_exe_path(const wchar_t *raw)
{
    if (!raw) return L"";
    while (*raw == L' ' || *raw == L'\t') ++raw;
    if (*raw == L'\0') return L"";
    if (*raw == L'"') {
        ++raw;
        const wchar_t *end = std::wcschr(raw, L'"');
        return end ? std::wstring(raw, static_cast<size_t>(end - raw))
                   : std::wstring(raw);
    }
    const wchar_t *end = raw;
    while (*end != L'\0' && *end != L' ' && *end != L'\t') ++end;
    return std::wstring(raw, static_cast<size_t>(end - raw));
}

PlyfsServiceProbe probe_plyfs_windows_service()
{
    PlyfsServiceProbe out;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return out;
    SC_HANDLE svc = OpenServiceW(scm, L"PlyFS", SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG);
    if (!svc) {
        svc = OpenServiceW(scm, L"PlyFS", SERVICE_QUERY_STATUS);
    }
    if (svc) {
        out.registered = true;
        SERVICE_STATUS_PROCESS st{};
        DWORD bytes = 0;
        if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO,
                                 reinterpret_cast<LPBYTE>(&st),
                                 sizeof(st), &bytes) != FALSE) {
            out.state = st.dwCurrentState;
            out.running = (st.dwCurrentState == SERVICE_RUNNING);
        }
        DWORD cfg_bytes = 0;
        QueryServiceConfigW(svc, nullptr, 0, &cfg_bytes);
        if (cfg_bytes > 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER) {
            std::vector<uint8_t> buf(cfg_bytes, 0);
            auto *cfg = reinterpret_cast<QUERY_SERVICE_CONFIGW *>(buf.data());
            if (QueryServiceConfigW(svc, cfg, cfg_bytes, &cfg_bytes) != FALSE &&
                cfg->lpBinaryPathName != nullptr) {
                out.binary_path = extract_service_exe_path(cfg->lpBinaryPathName);
            }
        }
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return out;
}

bool doctor_sha256_file_hex(const std::wstring &path,
                            uint64_t *size_out,
                            std::string *hex_out)
{
    if (!size_out || !hex_out) return false;
    *size_out = 0;
    hex_out->clear();
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER fsz{};
    if (GetFileSizeEx(file, &fsz) == FALSE || fsz.QuadPart < 0) {
        CloseHandle(file);
        return false;
    }
    *size_out = static_cast<uint64_t>(fsz.QuadPart);

    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    bool ok = false;
    uint8_t digest[32]{};
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) >= 0) {
        DWORD obj_len = 0;
        DWORD cb = 0;
        if (BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH,
                              reinterpret_cast<PUCHAR>(&obj_len), sizeof(obj_len),
                              &cb, 0) >= 0 && obj_len > 0) {
            std::vector<uint8_t> hash_obj(obj_len, 0);
            if (BCryptCreateHash(alg, &hash, hash_obj.data(), obj_len,
                                 nullptr, 0, 0) >= 0) {
                std::vector<uint8_t> chunk(65536, 0);
                ok = true;
                for (;;) {
                    DWORD read = 0;
                    if (ReadFile(file, chunk.data(),
                                 static_cast<DWORD>(chunk.size()),
                                 &read, nullptr) == FALSE) {
                        ok = false;
                        break;
                    }
                    if (read == 0) break;
                    if (BCryptHashData(hash, chunk.data(), read, 0) < 0) {
                        ok = false;
                        break;
                    }
                }
                if (ok) {
                    ok = BCryptFinishHash(hash, digest, sizeof(digest), 0) >= 0;
                }
            }
        }
    }
    if (hash) BCryptDestroyHash(hash);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    CloseHandle(file);
    if (!ok) return false;

    static constexpr char kHex[] = "0123456789abcdef";
    hex_out->reserve(64);
    for (uint8_t b : digest) {
        hex_out->push_back(kHex[b >> 4]);
        hex_out->push_back(kHex[b & 0x0Fu]);
    }
    return true;
}

struct PluginManifestIntegrityProbe {
    bool checked = false;
    bool healthy = true;
    size_t mismatches = 0;
    std::vector<std::string> mismatch_names;
};

PluginManifestIntegrityProbe probe_plugins_manifest_integrity(const std::wstring &plugins_dir)
{
    PluginManifestIntegrityProbe out;
    if (plugins_dir.empty()) return out;
    const std::wstring manifest_path = plugins_dir + L"\\plugins.manifest";
    if (GetFileAttributesW(manifest_path.c_str()) == INVALID_FILE_ATTRIBUTES) {
        return out;
    }
    out.checked = true;
    fastfs::manifest::PluginManifest manifest;
    std::string err;
    if (!fastfs::manifest::load_plugin_manifest(plugins_dir, &manifest, &err)) {
        out.healthy = false;
        out.mismatches = 1;
        out.mismatch_names.push_back("plugins.manifest");
        return out;
    }
    for (const auto &entry : manifest.plugins) {
        if (entry.plugin_dll.empty() || entry.sha256_hex.size() != 64) continue;
        const std::wstring dll_path = plugins_dir + L"\\" + entry.plugin_dll;
        uint64_t actual_size = 0;
        std::string actual_hex;
        const bool match =
            doctor_sha256_file_hex(dll_path, &actual_size, &actual_hex) &&
            actual_size == entry.file_size &&
            _stricmp(actual_hex.c_str(), entry.sha256_hex.c_str()) == 0;
        if (!match) {
            out.healthy = false;
            ++out.mismatches;
            if (out.mismatch_names.size() < 8) {
                out.mismatch_names.push_back(
                    !entry.plugin_dll_utf8.empty() ? entry.plugin_dll_utf8 : "plugin");
            }
        }
    }
    return out;
}

int run_doctor(int argc, wchar_t **argv)
{
    bool json = false;
    bool fix = false;
    bool smoke = false;
    for (int index = 0; index < argc; ++index) {
        if (plyfs_cli::is_help_flag(argv[index])) {
            print_subcommand_help(stdout, L"doctor");
            return static_cast<int>(ExitCode::Ok);
        }
        if (plyfs_cli::is_json_flag(argv[index])) {
            json = true;
            continue;
        }
        if (std::wcscmp(argv[index], L"--fix") == 0) {
            fix = true;
            continue;
        }
        if (std::wcscmp(argv[index], L"--smoke") == 0) {
            smoke = true;
            continue;
        }
        std::fprintf(stderr, "%s: %s\n", kCliName,
                     plyfs_cli::is_zh() ? "doctor 参数无效" : "invalid doctor arguments");
        print_subcommand_help(stderr, L"doctor");
        return static_cast<int>(ExitCode::Usage);
    }

    const bool zh = plyfs_cli::is_zh();
    if (smoke && fix) {
        std::fprintf(stderr, "%s: %s\n", kCliName,
                     zh ? "doctor --smoke 与 --fix 不能同时使用"
                        : "doctor --smoke cannot be combined with --fix");
        return static_cast<int>(ExitCode::Usage);
    }
    if (smoke) {
        wchar_t exe_buf[32768] = {};
        const DWORD exe_len = GetModuleFileNameW(
            nullptr, exe_buf, static_cast<DWORD>(std::size(exe_buf)));
        const std::filesystem::path exe_path =
            (exe_len > 0 && exe_len < std::size(exe_buf))
                ? std::filesystem::path(std::wstring(exe_buf, exe_len))
                : std::filesystem::path();
        const char *ver =
#ifdef PLYFS_VERSION_STRING
            PLYFS_VERSION_STRING;
#else
            "0.7.0";
#endif
        const auto smoke_rep = plyfs_cli::smoke::run_smoke_checks(exe_path, ver);
        if (json) {
            std::printf("%s\n", plyfs_cli::smoke::format_smoke_json(smoke_rep).c_str());
        } else {
            std::printf("%s", plyfs_cli::smoke::format_smoke_text(smoke_rep, zh).c_str());
        }
        return static_cast<int>(smoke_rep.ok ? ExitCode::Ok : ExitCode::ManagerRejected);
    }

    auto rep = fastfs::security::probe_projfs_environment();

    if (fix) {
        if (rep.ready()) {
            if (json) {
                std::printf("{\"ok\":true,\"command\":\"doctor\",\"fix\":true,\"already_ready\":true}\n");
            } else {
                std::printf("%s\n", zh
                    ? "ProjFS (Client-ProjFS / prjflt) 已就绪，无需修复。"
                    : "ProjFS (Client-ProjFS / prjflt) is already ready; no action needed.");
            }
            return static_cast<int>(ExitCode::Ok);
        }
        if (!is_process_elevated()) {
            const char *msg = zh
                ? "启用 Windows 内置 ProjFS 需要管理员权限；请以管理员打开终端后运行:\n"
                  "  plyfs doctor --fix\n"
                  "或执行:\n"
                  "  Enable-WindowsOptionalFeature -Online -FeatureName Client-ProjFS -NoRestart"
                : "Enabling built-in Windows ProjFS requires an Administrator terminal. Run:\n"
                  "  plyfs doctor --fix\n"
                  "or in Admin PowerShell:\n"
                  "  Enable-WindowsOptionalFeature -Online -FeatureName Client-ProjFS -NoRestart";
            if (json) {
                std::printf("{\"ok\":false,\"command\":\"doctor\",\"fix\":true,\"error\":\"elevation_required\",\"message\":\"%s\"}\n",
                            json_escape(msg).c_str());
            } else {
                std::fprintf(stderr, "%s: %s\n", kCliName, msg);
            }
            return static_cast<int>(ExitCode::ManagerRejected);
        }
        if (!json) {
            std::printf("%s\n", zh
                ? "正在调用 DISM 启用 Windows 内置 ProjFS (Client-ProjFS)..."
                : "Enabling built-in Windows ProjFS (Client-ProjFS) via DISM...");
        }
        DWORD dism_code = 0;
        const bool dism_ok = run_dism_enable_projfs(&dism_code);
        rep = fastfs::security::probe_projfs_environment();
        if (dism_ok) {
            const bool reboot_req = (dism_code == ERROR_SUCCESS_REBOOT_REQUIRED);
            if (json) {
                std::printf("{\"ok\":true,\"command\":\"doctor\",\"fix\":true,\"dism_exit_code\":%lu,\"reboot_required\":%s,\"projfs_ready\":%s}\n",
                            static_cast<unsigned long>(dism_code),
                            reboot_req ? "true" : "false",
                            rep.ready() ? "true" : "false");
            } else if (reboot_req) {
                std::printf("%s\n", zh
                    ? "Client-ProjFS 已启用，重启 Windows 后生效。"
                    : "Client-ProjFS enabled; please reboot Windows to complete activation.");
            } else {
                std::printf("%s\n", zh
                    ? "Client-ProjFS 启用成功，ProjFS 已就绪。"
                    : "Client-ProjFS enabled successfully; ProjFS is ready.");
            }
            return static_cast<int>(ExitCode::Ok);
        }
        if (json) {
            std::printf("{\"ok\":false,\"command\":\"doctor\",\"fix\":true,\"dism_exit_code\":%lu,\"projfs_ready\":%s}\n",
                        static_cast<unsigned long>(dism_code),
                        rep.ready() ? "true" : "false");
        } else {
            std::fprintf(stderr, zh
                ? "%s: DISM 启用 Client-ProjFS 失败 (exit=%lu)。若当前系统版本不包含 ProjFS，可改用 WinFsp 或 Dokany 2 作为替代驱动。\n"
                : "%s: DISM failed to enable Client-ProjFS (exit=%lu). If your Windows edition lacks ProjFS, install WinFsp or Dokany 2 as a fallback driver.\n",
                kCliName, static_cast<unsigned long>(dism_code));
        }
        return static_cast<int>(ExitCode::ManagerRejected);
    }

    const bool winfsp_present = probe_optional_driver_dll(L"winfsp-x64.dll", true);
    const auto dokan_probe = fastfs::security::probe_dokany_runtime();
    const bool dokany_present = dokan_probe.dll_present ||
                                probe_optional_driver_dll(L"dokan2.dll", false);
    const bool dokany_ready = dokan_probe.ready();
    const bool any_frontend_ready = winfsp_present || dokany_ready || rep.ready();
    const char *effective_frontend =
        winfsp_present ? "winfsp" : (dokany_ready ? "dokan" : (rep.ready() ? "projfs" : "none"));
    const PlyfsServiceProbe plyfs_svc = probe_plyfs_windows_service();
    std::wstring service_plugins_dir;
    if (plyfs_svc.registered && !plyfs_svc.binary_path.empty()) {
        const size_t sep = plyfs_svc.binary_path.find_last_of(L"\\/");
        if (sep != std::wstring::npos) {
            service_plugins_dir = plyfs_svc.binary_path.substr(0, sep) + L"\\plugins";
        }
    }
    PluginManifestIntegrityProbe plugins_integrity =
        probe_plugins_manifest_integrity(service_plugins_dir);
    const std::wstring local_plugins_dir =
        fastfs::manifest::executable_plugins_directory();
    if (!local_plugins_dir.empty() &&
        (service_plugins_dir.empty() ||
         _wcsicmp(local_plugins_dir.c_str(), service_plugins_dir.c_str()) != 0)) {
        const PluginManifestIntegrityProbe local_integrity =
            probe_plugins_manifest_integrity(local_plugins_dir);
        if (local_integrity.checked && !local_integrity.healthy) {
            plugins_integrity.checked = true;
            plugins_integrity.healthy = false;
            plugins_integrity.mismatches += local_integrity.mismatches;
            for (const auto &n : local_integrity.mismatch_names) {
                if (plugins_integrity.mismatch_names.size() < 8) {
                    plugins_integrity.mismatch_names.push_back(n);
                }
            }
        }
    }
    std::string mismatch_summary;
    for (size_t i = 0; i < plugins_integrity.mismatch_names.size(); ++i) {
        if (i > 0) mismatch_summary += ", ";
        mismatch_summary += plugins_integrity.mismatch_names[i];
    }
    const bool dokany_outdated = dokany_ready && dokan_probe.driver_version > 0 &&
                                 dokan_probe.driver_version < 230;
    const std::string hint = winfsp_present
        ? (zh ? "WinFsp 运行时已就绪（首选零盘写入挂载引擎）。"
              : "WinFsp runtime is ready (primary zero-write engine).")
        : (dokany_ready
               ? (dokany_outdated
                      ? (zh ? "Dokany 2 运行时已就绪但版本偏旧（<2.3.0）；建议安装 WinFsp（https://winfsp.dev/rel/）或更新 Dokany 2（https://github.com/dokan-dev/dokany/releases）。"
                            : "Dokany 2 runtime is ready but outdated (<2.3.0); install WinFsp (https://winfsp.dev/rel/) or update Dokany 2 (https://github.com/dokan-dev/dokany/releases).")
                      : (zh ? "Dokany 2 运行时已就绪（备选零盘写入引擎；推荐安装 WinFsp：https://winfsp.dev/rel/）。"
                            : "Dokany 2 runtime is ready (secondary zero-write engine; WinFsp is recommended: https://winfsp.dev/rel/)."))
               : fastfs::security::format_projfs_remediation_hint(rep, zh));
    const std::string ext_fe_cfg =
        fastfs::worker::resolve_configured_external_frontend_name();
    std::string external_frontends_summary;
    bool ext_fe_cfg_registered = false;
    {
        const std::wstring plug_dir = fastfs::manifest::executable_plugins_directory();
        fastfs::manifest::PluginManifest pm;
        std::string pm_err;
        if (!plug_dir.empty() && fastfs::manifest::load_plugin_manifest(plug_dir, &pm, &pm_err)) {
            const auto ext_fes = fastfs::manifest::list_external_frontends(pm);
            for (size_t i = 0; i < ext_fes.size(); ++i) {
                if (i > 0) external_frontends_summary += ", ";
                external_frontends_summary += ext_fes[i].frontend;
                if (!ext_fe_cfg.empty() && ext_fes[i].frontend == ext_fe_cfg) {
                    ext_fe_cfg_registered = true;
                }
            }
        }
    }
    const bool ext_fe_cfg_missing = !ext_fe_cfg.empty() && !ext_fe_cfg_registered;
    const std::string effective_frontend_display =
        (!ext_fe_cfg.empty() && ext_fe_cfg_registered)
            ? ext_fe_cfg
            : std::string(effective_frontend);
    if (json) {
        std::printf(
            "{\"ok\":%s,\"command\":\"doctor\",\"dokany_ready\":%s,"
            "\"dokany_driver_version\":%lu,\"projfs_ready\":%s,"
            "\"effective_frontend\":\"%s\",\"external_frontends\":\"%s\","
            "\"configured_default_frontend\":\"%s\",\"configured_frontend_missing\":%s,"
            "\"dll_present\":%s,\"driver_present\":%s,"
            "\"service_registered\":%s,\"service_running\":%s,"
            "\"service_state_unknown\":%s,\"service_state\":%lu,"
            "\"plyfs_service_registered\":%s,\"plyfs_service_running\":%s,"
            "\"service_plugins_healthy\":%s,\"service_plugins_mismatches\":%zu,"
            "\"winfsp_present\":%s,\"dokany_present\":%s,"
            "\"remediation\":\"%s\"}\n",
            any_frontend_ready ? "true" : "false",
            dokany_ready ? "true" : "false",
            static_cast<unsigned long>(dokan_probe.driver_version),
            rep.ready() ? "true" : "false",
            json_escape(effective_frontend_display).c_str(),
            json_escape(external_frontends_summary).c_str(),
            json_escape(ext_fe_cfg).c_str(),
            ext_fe_cfg_missing ? "true" : "false",
            rep.dll_present ? "true" : "false",
            rep.driver_present ? "true" : "false",
            rep.service_registered ? "true" : "false",
            rep.service_running ? "true" : "false",
            rep.service_state_unknown ? "true" : "false",
            static_cast<unsigned long>(rep.service_current_state),
            plyfs_svc.registered ? "true" : "false",
            plyfs_svc.running ? "true" : "false",
            plugins_integrity.healthy ? "true" : "false",
            plugins_integrity.mismatches,
            winfsp_present ? "true" : "false",
            dokany_present ? "true" : "false",
            json_escape(hint).c_str());
    } else {
        std::printf("dokany_ready: %s\ndokany_driver_version: %lu\n"
                    "projfs_ready: %s\neffective_frontend: %s\n"
                    "dll_present: %s\ndriver_present: %s\n"
                    "service_registered: %s\nservice_running: %s\n"
                    "plyfs_service_registered: %s\nplyfs_service_running: %s\n"
                    "service_plugins_healthy: %s\n"
                    "winfsp_present: %s\ndokany_present: %s\n",
                    dokany_ready ? "true" : "false",
                    static_cast<unsigned long>(dokan_probe.driver_version),
                    rep.ready() ? "true" : "false",
                    effective_frontend_display.c_str(),
                    rep.dll_present ? "true" : "false",
                    rep.driver_present ? "true" : "false",
                    rep.service_registered ? "true" : "false",
                    rep.service_running ? "true" : "false",
                    plyfs_svc.registered ? "true" : "false",
                    plyfs_svc.running ? "true" : "false",
                    plugins_integrity.healthy ? "true" : "false",
                    winfsp_present ? "true" : "false",
                    dokany_present ? "true" : "false");
        if (!external_frontends_summary.empty()) {
            std::printf("external_frontends: %s\n", external_frontends_summary.c_str());
        }
        std::printf("%s\n", hint.c_str());
        if (ext_fe_cfg_missing) {
            std::printf(
                zh
                    ? "警告: 配置的默认外部前端 '%s' 未在 plugins.manifest 中登记（可能被公开版升级覆盖），挂载将自动回退到 '%s'；请重新安装对应插件包，或运行 `plyfs config set default_frontend auto` 消除此警告。\n"
                    : "Warning: configured default external frontend '%s' is not registered in plugins.manifest (possibly overwritten by an upgrade); mounts will fall back to '%s'. Reinstall the plugin package or run `plyfs config set default_frontend auto`.\n",
                ext_fe_cfg.c_str(),
                effective_frontend_display.c_str());
        }
        if (!plugins_integrity.healthy) {
            std::printf(zh
                ? "警告: 检测到 PlyFS 插件清单 (plugins.manifest) 与磁盘 DLL 不一致（%zu 项: %s），服务侧挂载将被安全策略拒绝；请重新运行最新版安装程序修复。\n"
                : "Warning: PlyFS plugins.manifest does not match DLLs on disk (%zu mismatch(es): %s); service-owned mounts will be rejected. Re-run the latest installer to re-sync.\n",
                plugins_integrity.mismatches,
                mismatch_summary.c_str());
        }
        if (!plyfs_svc.running) {
            std::printf("%s\n", zh
                ? (plyfs_svc.registered
                       ? "提示: PlyFS Windows 服务已注册但未运行；以管理员运行 `plyfs-service --start` 启动，或使用 `plyfs mount --direct <镜像> <目录>` 免服务前台挂载。"
                       : "提示: PlyFS Windows 服务未安装（右键菜单与 plyfs list/status/unmount 需要该服务）；以管理员运行安装程序勾选服务安装，或使用 `plyfs mount --direct <镜像> <目录>` 免服务前台挂载。")
                : (plyfs_svc.registered
                       ? "Note: PlyFS Windows Service is registered but not running. Start it as Administrator (`plyfs-service --start`), or use `plyfs mount --direct <source> <dir>`."
                       : "Note: PlyFS Windows Service is not installed (required for Explorer menu and `plyfs list/status/unmount`). Re-run the installer as Administrator, or use `plyfs mount --direct <source> <dir>`."));
        }
        if (winfsp_present) {
            std::printf("%s\n", zh
                ? "提示: WinFsp 零盘写入引擎已就绪，服务挂载、--direct 与 CowGit 均默认首选 WinFsp（回退顺序: WinFsp > Dokany 2 > ProjFS）。"
                : "Tip: WinFsp zero-write engine is ready and preferred by default for service mounts, --direct, and CowGit (fallback order: WinFsp > Dokany 2 > ProjFS).");
        } else if (dokany_ready) {
            std::printf("%s\n", zh
                ? "提示: 当前回退使用 Dokany 2 引擎；建议安装 WinFsp：winget install WinFsp.WinFsp"
                : "Tip: Dokany 2 fallback is active; WinFsp is recommended: winget install WinFsp.WinFsp");
        } else if (rep.ready()) {
            std::printf("%s\n", zh
                ? "提示: 当前使用 Windows 内置 ProjFS 免驱动模式（大文件读取会触发磁盘水合）。推荐安装 WinFsp 获得稳定零盘写入体验：winget install WinFsp.WinFsp"
                : "Tip: Windows built-in ProjFS fallback is ready (reads hydrate files to disk). Install WinFsp for zero-write mounts: winget install WinFsp.WinFsp");
        } else {
            std::printf("%s\n", zh
                ? "推荐驱动（首选 WinFsp 零盘写入；亦可用内置 ProjFS 或 Dokany 2）:\n"
                  "  WinFsp   : winget install WinFsp.WinFsp\n"
                  "  Dokany 2 : winget install Dokan-dev.Dokan2"
                : "Recommended drivers (WinFsp preferred for zero-write mounts; ProjFS or Dokany 2 as fallback):\n"
                  "  WinFsp   : winget install WinFsp.WinFsp\n"
                  "  Dokany 2 : winget install Dokan-dev.Dokan2");
        }
    }
#ifdef PLYFS_VERSION_STRING
    plyfs_cli::maybe_print_cached_update_hint(PLYFS_VERSION_STRING, json, zh);
#endif
    return any_frontend_ready ? static_cast<int>(ExitCode::Ok) : 1;
}

int run_cleanup_shadow(int argc, wchar_t **argv)
{
    bool json = false;
    bool dry_run = false;
    std::wstring target_dir;
    for (int index = 0; index < argc; ++index) {
        if (plyfs_cli::is_help_flag(argv[index])) {
            print_subcommand_help(stdout, L"cleanup-shadow");
            return static_cast<int>(ExitCode::Ok);
        }
        if (plyfs_cli::is_json_flag(argv[index])) { json = true; continue; }
        if (std::wcscmp(argv[index], L"--dry-run") == 0 ||
            std::wcscmp(argv[index], L"-n") == 0) { dry_run = true; continue; }
        if (argv[index][0] != L'-' && target_dir.empty()) {
            target_dir = argv[index];
            continue;
        }
        std::fprintf(stderr, plyfs_cli::is_zh() ? PLYFS_CLI_PREFIX "cleanup-shadow 参数无效\n" : PLYFS_CLI_PREFIX "cleanup-shadow invalid arguments\n");
        print_usage(stderr);
        return static_cast<int>(ExitCode::Usage);
    }
    if (target_dir.empty()) {
        std::fprintf(stderr, plyfs_cli::is_zh() ? PLYFS_CLI_PREFIX "cleanup-shadow 缺少 <directory>\n" : PLYFS_CLI_PREFIX "cleanup-shadow missing <directory>\n");
        print_usage(stderr);
        return static_cast<int>(ExitCode::Usage);
    }
    fastfs::security::ProjFsShadowCleanupReport rep{};
    std::string err;
    if (!fastfs::security::cleanup_stale_projfs_shadow(target_dir, dry_run, &rep, &err)) {
        if (json) {
            std::printf("{\"ok\":false,\"command\":\"cleanup-shadow\",\"error\":\"cleanup_failed\",\"message\":\"%s\"}\n",
                        json_escape(err).c_str());
        }
        std::fprintf(stderr, PLYFS_CLI_PREFIX "cleanup-shadow failed: %s\n", err.c_str());
        return static_cast<int>(ExitCode::SourceRejected);
    }
    if (json) {
        std::printf(
            "{\"ok\":true,\"command\":\"cleanup-shadow\",\"dry_run\":%s,"
            "\"root_had_projfs_reparse\":%s,\"root_reparse_cleared\":%s,"
            "\"scanned_entries\":%zu,\"removed_placeholders\":%zu,"
            "\"removed_tombstones\":%zu,\"removed_empty_virtual_dirs\":%zu,"
            "\"preserved_full_files\":%zu,\"skipped_nonempty_dirs\":%zu}\n",
            rep.dry_run ? "true" : "false",
            rep.root_had_projfs_reparse ? "true" : "false",
            rep.root_reparse_cleared ? "true" : "false",
            rep.scanned_entries, rep.removed_placeholders, rep.removed_tombstones,
            rep.removed_empty_virtual_dirs, rep.preserved_full_files, rep.skipped_nonempty_dirs);
    } else {
        std::printf("cleanup-shadow ok (%s): placeholders=%zu tombstones=%zu virtual_dirs=%zu "
                    "root_reparse_cleared=%s preserved_user_files=%zu\n",
                    rep.dry_run ? "dry-run" : "applied",
                    rep.removed_placeholders, rep.removed_tombstones,
                    rep.removed_empty_virtual_dirs,
                    rep.root_reparse_cleared ? "true" : "false",
                    rep.preserved_full_files);
    }
    return static_cast<int>(ExitCode::Ok);
}

#ifdef PLYFS_CLI_BRAND
int run_sshfs(int argc, wchar_t **argv)
{
    std::vector<std::string> args;
    args.reserve(argc > 0 ? static_cast<size_t>(argc) : 0);
    for (int i = 0; i < argc; ++i) {
        std::string u;
        if (!to_utf8(argv[i], &u)) {
            std::fprintf(stderr, "%s: sshfs 参数 UTF-8 编码失败\n", kCliName);
            return static_cast<int>(ExitCode::Usage);
        }
        args.push_back(std::move(u));
    }
    plyfs_cli::SshfsParsedArgs parsed;
    std::string err;
    if (!plyfs_cli::parse_sshfs_args(args, &parsed, &err)) {
        std::fprintf(stderr, "%s: %s\n", kCliName, err.c_str());
        return static_cast<int>(ExitCode::Usage);
    }
    if (parsed.show_help) {
        const std::string prog = std::string(kCliName) + " sshfs";
        plyfs_cli::print_sshfs_usage(stdout, prog.c_str());
        return static_cast<int>(ExitCode::Ok);
    }
    if (parsed.show_version) {
        std::printf("%s sshfs %s\n", kCliName,
#ifdef PLYFS_VERSION_STRING
                    PLYFS_VERSION_STRING
#else
                    "0.7.0"
#endif
        );
        return static_cast<int>(ExitCode::Ok);
    }
    if (parsed.dry_run) {
        plyfs_cli::print_sshfs_dry_run(stdout, parsed);
        return static_cast<int>(ExitCode::Ok);
    }
    auto u8_to_w = [](const std::string &s) -> std::wstring {
        if (s.empty()) return {};
        int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
        if (n <= 0) return std::wstring(s.begin(), s.end());
        std::wstring w(static_cast<size_t>(n), L'\0');
        MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), &w[0], n);
        return w;
    };
    FormatProbeOptions popts;
    popts.options = parsed.backend_opts;
    if (!parsed.plugins_dir.empty()) {
        popts.plugins_dir = u8_to_w(parsed.plugins_dir);
    }
    FrontendType fe = FrontendType::Auto;
    if (parsed.frontend == "projfs") fe = FrontendType::ProjFs;
    else if (parsed.frontend == "smb" || parsed.frontend == "smb3" || parsed.frontend == "smb-loopback") fe = FrontendType::Smb;
    else if (parsed.frontend == "dokan") fe = FrontendType::Dokan;
    else if (parsed.frontend == "winfsp") fe = FrontendType::WinFsp;
    return run_direct_mount_inprocess(
        u8_to_w(parsed.normalized_sftp_uri),
        u8_to_w(parsed.mount_point),
        popts,
        !parsed.writable,
        fe);
}
#endif

int run_config_cli(int argc, wchar_t **argv)
{
    const bool zh = plyfs_cli::is_zh();
    bool json_mode = false;
    bool system_scope = false;
    std::vector<std::wstring> pos;
    for (int i = 0; i < argc; ++i) {
        const std::wstring a = argv[i];
        if (plyfs_cli::is_help_flag(argv[i])) {
            plyfs_cli::print_command_or_topic_help(stdout, L"config", L"", kIsPlyfs, zh);
            return static_cast<int>(ExitCode::Ok);
        }
        if (plyfs_cli::is_json_flag(argv[i])) {
            json_mode = true;
        } else if (a == L"--system") {
            system_scope = true;
        } else {
            pos.push_back(a);
        }
    }

    const std::wstring sub = pos.empty() ? L"show" : pos[0];
    if (sub == L"path") {
        const std::string p = system_scope
            ? plyfs::config::resolve_system_config_path()
            : plyfs::config::resolve_user_config_path();
        if (json_mode) {
            std::printf("{\"ok\":true,\"scope\":\"%s\",\"path\":\"%s\"}\n",
                        system_scope ? "system" : "user",
                        json_escape(p).c_str());
        } else {
            std::printf("%s\n", p.c_str());
        }
        return static_cast<int>(ExitCode::Ok);
    }

    if (sub == L"show") {
        const auto res = plyfs::config::load_effective_config(system_scope);
        const auto &c = res.config;
        if (json_mode) {
            std::printf(
                "{\"ok\":true,\"scope\":\"%s\","
                "\"system_config_path\":\"%s\",\"loaded_system_file\":%s,"
                "\"user_config_path\":\"%s\",\"loaded_user_file\":%s,"
                "\"default_frontend\":\"%s\","
                "\"memory_profile\":\"%s\","
                "\"idle_ttl_sec\":%llu,"
                "\"dwarfs_block_cache_mb\":%zu,"
                "\"dwarfs_data_cache_mb\":%zu,"
                "\"dwarfs_small_file_max_kb\":%zu,"
                "\"dwarfs_workers\":%u,"
                "\"dwarfs_alloc_mode\":\"%s\","
                "\"dir_cache_max_entries\":%zu,"
                "\"neg_cache_max_entries\":%zu,"
                "\"disk_cache_dir\":\"%s\","
                "\"has_disk_cache_budget_mb\":%s,"
                "\"disk_cache_budget_mb\":%llu,"
                "\"allow_unsigned_driver_dll\":%s}\n",
                system_scope ? "system" : "effective",
                json_escape(res.system_config_path).c_str(),
                res.loaded_system_file ? "true" : "false",
                json_escape(res.user_config_path).c_str(),
                res.loaded_user_file ? "true" : "false",
                json_escape(c.default_frontend).c_str(),
                plyfs::config::memory_profile_name(c.memory_profile),
                static_cast<unsigned long long>(c.idle_ttl_sec),
                c.dwarfs_block_cache_mb,
                c.has_explicit_dwarfs_data_cache_mb
                    ? c.dwarfs_data_cache_mb
                    : c.dwarfs_winfsp_default_data_cache_mb,
                c.dwarfs_small_file_max_kb,
                c.dwarfs_workers,
                plyfs::config::dwarfs_alloc_mode_name(c.dwarfs_alloc_mode),
                c.dir_cache_max_entries,
                c.neg_cache_max_entries,
                json_escape(c.disk_cache_dir).c_str(),
                c.has_disk_cache_budget_mb ? "true" : "false",
                static_cast<unsigned long long>(c.disk_cache_budget_mb),
                c.allow_unsigned_driver_dll ? "true" : "false");
        } else {
            std::printf("%s: %s (%s)\n",
                        zh ? "系统配置" : "system_config",
                        res.system_config_path.c_str(),
                        res.loaded_system_file ? (zh ? "已加载" : "loaded")
                                               : (zh ? "未创建" : "absent"));
            if (!system_scope) {
                std::printf("%s: %s (%s)\n",
                            zh ? "用户配置" : "user_config",
                            res.user_config_path.c_str(),
                            res.loaded_user_file ? (zh ? "已加载" : "loaded")
                                                 : (zh ? "未创建" : "absent"));
            }
            std::printf("\n%s", plyfs::config::serialize_config_toml(c).c_str());
        }
        return static_cast<int>(ExitCode::Ok);
    }

    if (sub == L"get") {
        if (pos.size() != 2) {
            std::fprintf(stderr, zh ? "%s config get: 需要 <key>\n" : "%s config get: requires <key>\n", kCliName);
            return static_cast<int>(ExitCode::Usage);
        }
        std::string key;
        to_utf8(pos[1], &key);
        const auto res = plyfs::config::load_effective_config(system_scope);
        std::string val;
        if (!plyfs::config::get_config_key_string(res.config, key, &val)) {
            std::fprintf(stderr, zh ? "%s config get: 未知配置项 '%s'\n" : "%s config get: unknown key '%s'\n",
                         kCliName, key.c_str());
            return static_cast<int>(ExitCode::Usage);
        }
        if (json_mode) {
            std::printf("{\"ok\":true,\"key\":\"%s\",\"value\":\"%s\"}\n",
                        json_escape(key).c_str(), json_escape(val).c_str());
        } else {
            std::printf("%s\n", val.c_str());
        }
        return static_cast<int>(ExitCode::Ok);
    }

    if (sub == L"set") {
        if (pos.size() != 3) {
            std::fprintf(stderr, zh ? "%s config set: 需要 <key> <value>\n" : "%s config set: requires <key> <value>\n", kCliName);
            return static_cast<int>(ExitCode::Usage);
        }
        std::string key, val;
        to_utf8(pos[1], &key);
        to_utf8(pos[2], &val);

        const std::string target_path = system_scope
            ? plyfs::config::resolve_system_config_path()
            : plyfs::config::resolve_user_config_path();
        plyfs::config::PlyfsConfig cfg;
        plyfs::config::apply_memory_profile_defaults(plyfs::config::MemoryProfile::Balanced, &cfg);
        {
            const auto existing = plyfs::config::load_effective_config(system_scope);
            cfg = existing.config;
            if (!system_scope) {
                cfg.allow_unsigned_driver_dll = false;
            }
        }
        std::string err;
        if (!plyfs::config::set_config_key_value(key, val, &cfg, system_scope, &err)) {
            std::fprintf(stderr, "%s config set: %s\n", kCliName, err.c_str());
            return static_cast<int>(ExitCode::Usage);
        }
        if (!plyfs::config::save_config_file(target_path, cfg, &err)) {
            std::fprintf(stderr, "%s config set: %s\n", kCliName, err.c_str());
            return static_cast<int>(ExitCode::ManagerRejected);
        }
        if (json_mode) {
            std::printf("{\"ok\":true,\"scope\":\"%s\",\"path\":\"%s\",\"key\":\"%s\",\"value\":\"%s\"}\n",
                        system_scope ? "system" : "user",
                        json_escape(target_path).c_str(),
                        json_escape(key).c_str(),
                        json_escape(val).c_str());
        } else {
            std::printf("%s: %s = %s (%s)\n",
                        zh ? "已保存" : "Saved",
                        key.c_str(), val.c_str(), target_path.c_str());
        }
        return static_cast<int>(ExitCode::Ok);
    }

    if (sub == L"reset") {
        const std::string target_path = system_scope
            ? plyfs::config::resolve_system_config_path()
            : plyfs::config::resolve_user_config_path();
        plyfs::config::PlyfsConfig cfg;
        plyfs::config::apply_memory_profile_defaults(plyfs::config::MemoryProfile::Balanced, &cfg);
        std::string err;
        if (!plyfs::config::save_config_file(target_path, cfg, &err)) {
            std::fprintf(stderr, "%s config reset: %s\n", kCliName, err.c_str());
            return static_cast<int>(ExitCode::ManagerRejected);
        }
        if (json_mode) {
            std::printf("{\"ok\":true,\"scope\":\"%s\",\"path\":\"%s\",\"reset\":true}\n",
                        system_scope ? "system" : "user",
                        json_escape(target_path).c_str());
        } else {
            std::printf("%s: %s\n",
                        zh ? "已恢复默认配置" : "Reset config to defaults",
                        target_path.c_str());
        }
        return static_cast<int>(ExitCode::Ok);
    }

    std::fprintf(stderr, zh ? "%s config: 未知子命令，运行 `%s help config`\n"
                            : "%s config: unknown subcommand; run `%s help config`\n",
                 kCliName, kCliName);
    return static_cast<int>(ExitCode::Usage);
}

int run_settings_cli(int argc, wchar_t **argv)
{
    const bool zh = plyfs_cli::is_zh();
    for (int i = 0; i < argc; ++i) {
        if (plyfs_cli::is_help_flag(argv[i])) {
            plyfs_cli::print_command_or_topic_help(stdout, L"settings", L"", kIsPlyfs, zh);
            return static_cast<int>(ExitCode::Ok);
        }
    }
    wchar_t self_path[32768]{};
    const DWORD n = GetModuleFileNameW(nullptr, self_path, static_cast<DWORD>(std::size(self_path)));
    if (n == 0 || n >= std::size(self_path)) {
        return static_cast<int>(ExitCode::ManagerRejected);
    }
    std::wstring dir(self_path, n);
    const size_t slash = dir.find_last_of(L"\\/");
    if (slash != std::wstring::npos) dir.resize(slash);
    const std::wstring helper = dir + L"\\plyfs-shell-open.exe";
    const DWORD attr = GetFileAttributesW(helper.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        std::fprintf(stderr,
                     zh ? "%s settings: 未找到 %ls；可使用 `%s config show` 查看/修改配置。\n"
                        : "%s settings: %ls not found; use `%s config show` to manage settings.\n",
                     kCliName, helper.c_str(), kCliName);
        return static_cast<int>(ExitCode::SourceRejected);
    }
    std::wstring cmd = L"\"" + helper + L"\" --settings";
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(helper.c_str(), cmd.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, dir.c_str(), &si, &pi)) {
        std::fprintf(stderr, zh ? "%s settings: 无法启动设置窗口。\n" : "%s settings: failed to launch settings window.\n", kCliName);
        return static_cast<int>(ExitCode::ManagerRejected);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return static_cast<int>(ExitCode::Ok);
}

} // namespace

int wmain(int argc, wchar_t **argv)
{
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);
    std::setlocale(LC_ALL, ".UTF8");
    plyfs::config::load_and_apply_runtime_config(false);

    // ADR-004: Restore verb alias stripped by `plyrun mount ...` or `plyrun cowgit ...`
    std::wstring invoked_cmd_w;
    std::vector<wchar_t *> effective_argv;
    {
        wchar_t inv_buf[64] = {};
        const DWORD inv_len = GetEnvironmentVariableW(L"PLYRUN_INVOKED_CMD", inv_buf, 64);
        if (inv_len > 0 && inv_len < 64) {
            invoked_cmd_w.assign(inv_buf, inv_len);
            SetEnvironmentVariableW(L"PLYRUN_INVOKED_CMD", nullptr);
            if (invoked_cmd_w == L"mount" || invoked_cmd_w == L"cowgit") {
                effective_argv.reserve(static_cast<size_t>(argc) + 1);
                effective_argv.push_back(argv[0]);
                effective_argv.push_back(invoked_cmd_w.data());
                for (int i = 1; i < argc; ++i) effective_argv.push_back(argv[i]);
                argc = static_cast<int>(effective_argv.size());
                argv = effective_argv.data();
            }
        }
    }

    if (argc == 2 && plyfs_cli::is_help_flag(argv[1])) {
        print_usage(stdout);
        return static_cast<int>(ExitCode::Ok);
    }
    if (argc == 2 && (std::wcscmp(argv[1], L"--version") == 0 ||
                      std::wcscmp(argv[1], L"-V") == 0 ||
                      std::wcscmp(argv[1], L"-v") == 0)) {
        std::printf("%s %s\n", kCliName,
#ifdef PLYFS_VERSION_STRING
                    PLYFS_VERSION_STRING
#else
                    "0.7.0"
#endif
        );
        return static_cast<int>(ExitCode::Ok);
    }
    if (argc >= 2 && std::wcscmp(argv[1], L"help") == 0) {
        const std::wstring cmd = (argc >= 3) ? std::wstring(argv[2]) : std::wstring();
        const std::wstring topic = (argc >= 4) ? std::wstring(argv[3]) : std::wstring();
        if (plyfs_cli::print_command_or_topic_help(
                stdout, cmd, topic, kIsPlyfs, plyfs_cli::is_zh())) {
            return static_cast<int>(ExitCode::Ok);
        }
        std::string cmd_utf8;
        to_utf8(cmd, &cmd_utf8);
        std::fprintf(stderr,
                     plyfs_cli::is_zh()
                         ? "%s: 未知的帮助主题或命令 '%s'；运行 `%s help` 查看总览。\n"
                         : "%s: unknown help topic or command '%s'; run `%s help` for an overview.\n",
                     kCliName, cmd_utf8.c_str(), kCliName);
        return static_cast<int>(ExitCode::Usage);
    }
    if (argc >= 2 && std::wcscmp(argv[1], L"plugin-manifest") == 0) {
#ifdef PLYFS_VERSION_STRING
        const char *ver_str = PLYFS_VERSION_STRING;
#else
        const char *ver_str = "0.7.0";
#endif
        const std::string toml = plyfs::interop::format_plugin_manifest_toml(ver_str);
        std::fwrite(toml.data(), 1, toml.size(), stdout);
        return static_cast<int>(ExitCode::Ok);
    }
    if (argc >= 2 && std::wcscmp(argv[1], L"doctor") == 0) {
        return run_doctor(argc - 2, argv + 2);
    }
    if (argc >= 2 && std::wcscmp(argv[1], L"config") == 0) {
        return run_config_cli(argc - 2, argv + 2);
    }
    if (argc >= 2 && std::wcscmp(argv[1], L"settings") == 0) {
        return run_settings_cli(argc - 2, argv + 2);
    }
    if (argc >= 2 && std::wcscmp(argv[1], L"update") == 0) {
#ifdef PLYFS_VERSION_STRING
        const char *ver_str = PLYFS_VERSION_STRING;
#else
        const char *ver_str = "0.0.0";
#endif
        return plyfs_cli::run_update_cli(kCliName, ver_str, argc - 2, argv + 2, plyfs_cli::is_zh());
    }
    if (argc >= 2 && std::wcscmp(argv[1], L"cleanup-shadow") == 0) {
        return run_cleanup_shadow(argc - 2, argv + 2);
    }
    if (argc >= 2 && std::wcscmp(argv[1], L"backends") == 0) {
        return run_backends(argc - 2, argv + 2);
    }
    if (argc >= 2 && std::wcscmp(argv[1], L"inspect") == 0) {
        return run_inspect(argc - 2, argv + 2);
    }
    if (argc >= 2 && std::wcscmp(argv[1], L"stats") == 0) {
        return run_stats(argc - 2, argv + 2);
    }
    if (argc >= 2 && std::wcscmp(argv[1], L"system-dirs") == 0) {
        return run_system_dirs(argc - 2, argv + 2);
    }
    if (argc >= 2 && std::wcscmp(argv[1], L"probe") == 0) {
        return run_probe(argc - 2, argv + 2);
    }
#ifdef PLYFS_CLI_BRAND
    if (argc >= 2 && std::wcscmp(argv[1], L"sshfs") == 0) {
        return run_sshfs(argc - 2, argv + 2);
    }
    if (argc >= 2 && std::wcscmp(argv[1], L"cow") == 0) {
        std::vector<std::wstring> cow_args;
        cow_args.reserve(static_cast<size_t>(argc > 2 ? argc - 2 : 0));
        for (int i = 2; i < argc; ++i) cow_args.emplace_back(argv[i]);
        return plyfs::cow_cli::run_cow_subcommand(cow_args, kCliName);
    }
#endif
    const bool manager_command = argc >= 2 &&
        (std::wcscmp(argv[1], L"mount") == 0 || std::wcscmp(argv[1], L"run") == 0 ||
         std::wcscmp(argv[1], L"list") == 0 || std::wcscmp(argv[1], L"ls") == 0 ||
         std::wcscmp(argv[1], L"status") == 0 || std::wcscmp(argv[1], L"cancel") == 0 ||
         std::wcscmp(argv[1], L"unmount") == 0 || std::wcscmp(argv[1], L"umount") == 0);
    if (manager_command && !configure_test_manager_namespace()) {
        for (int index = 2; index < argc; ++index) {
            if (plyfs_cli::is_json_flag(argv[index])) {
                std::printf("{\"ok\":false,\"error\":\"invalid_test_namespace\"}\n");
                break;
            }
        }
        std::fprintf(stderr, PLYFS_CLI_PREFIX "测试 namespace 需要合法非空 suffix 和显式 drive-absolute runtime root\n");
        return static_cast<int>(ExitCode::Usage);
    }
    if (argc >= 2 && std::wcscmp(argv[1], L"mount") == 0) {
        return run_mount(argc - 2, argv + 2);
    }
    if (argc >= 2 && std::wcscmp(argv[1], L"run") == 0) {
        return run_run(argc - 2, argv + 2);
    }
    if (argc >= 2 && (std::wcscmp(argv[1], L"list") == 0 || std::wcscmp(argv[1], L"ls") == 0)) {
        return run_list(argc - 2, argv + 2);
    }
    if (argc >= 2 && std::wcscmp(argv[1], L"status") == 0) {
        for (int index = 2; index < argc; ++index) {
            if (std::wcscmp(argv[index], L"--operation-id") == 0) {
                return run_operation_status(argc - 2, argv + 2);
            }
        }
        return run_mount_control("status", argc - 2, argv + 2);
    }
    if (argc >= 2 && std::wcscmp(argv[1], L"cancel") == 0) {
        return run_operation_cancel(argc - 2, argv + 2);
    }
    if (argc >= 2 && (std::wcscmp(argv[1], L"unmount") == 0 || std::wcscmp(argv[1], L"umount") == 0)) {
        return run_mount_control("unmount", argc - 2, argv + 2);
    }
    if (argc < 2) {
        std::fprintf(stderr,
                     plyfs_cli::is_zh() ? "%s: 缺少命令\n" : "%s: missing command\n",
                     kCliName);
    } else {
        std::string cmd_utf8;
        to_utf8(argv[1], &cmd_utf8);
        if (!kIsPlyfs) {
            std::fprintf(stderr,
                         "%s: 未知命令 '%s'（该命令尚未开放）；运行 `%s help` 查看可用命令。\n",
                         kCliName, cmd_utf8.c_str(), kCliName);
        } else {
            std::fprintf(stderr,
                         plyfs_cli::is_zh()
                             ? "%s: 未知命令 '%s'；运行 `%s help` 查看可用命令与专题帮助。\n"
                             : "%s: unknown command '%s'; run `%s help` for available commands and topics.\n",
                         kCliName, cmd_utf8.c_str(), kCliName);
        }
    }
    print_usage(stderr);
    return static_cast<int>(ExitCode::Usage);
}
