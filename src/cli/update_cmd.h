/**
 * @file update_cmd.h
 *
 * `plyfs update` CLI subcommand implementation (Phase 1):
 *   - `plyfs update --status [--json]`       Zero-network local update & channel status
 *   - `plyfs update --check [--json]`        Fetch & Ed25519-verify signed manifest
 *   - `plyfs update --check-bg`              Silent background check + optional Toast
 *   - `plyfs update --ignore <ver>`          Ignore a specific version
 *   - `plyfs update --clear-ignore`          Clear ignored version
 *   - `plyfs update [--yes] [--stage]`       Download, SHA-256 verify, stage or launch installer
 */

#pragma once

#include "runtime/config/plyfs_config.h"
#include "runtime/update/update_http_win.h"
#include "runtime/update/update_manifest.h"

#include <cstdio>
#include <ctime>
#include <cwchar>
#include <string>
#include <vector>

#ifdef _WIN32
#include <aclapi.h>
#include <io.h>
#include <shlobj.h>
#include <windows.h>
#endif

namespace plyfs_cli {

inline std::string update_json_escape(const std::string &s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
        case '"':  out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n";  break;
        case '\r': out += "\\r";  break;
        case '\t': out += "\\t";  break;
        default:
            if (c < 0x20) out += ' ';
            else out.push_back(static_cast<char>(c));
            break;
        }
    }
    return out;
}

inline std::string update_wide_to_utf8(const wchar_t *ws) {
    if (!ws || !*ws) return {};
#ifdef _WIN32
    const int n = WideCharToMultiByte(CP_UTF8, 0, ws, -1, nullptr, 0, nullptr, nullptr);
    if (n <= 1) return {};
    std::string out(static_cast<size_t>(n - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, ws, -1, out.data(), n - 1, nullptr, nullptr);
    return out;
#else
    return {};
#endif
}

inline std::string detect_install_root_utf8() {
#ifdef _WIN32
    wchar_t exe[MAX_PATH]{};
    DWORD n = GetModuleFileNameW(nullptr, exe, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return {};
    std::wstring p(exe, n);
    size_t slash = p.find_last_of(L"\\/");
    if (slash == std::wstring::npos) return {};
    std::wstring bin_dir = p.substr(0, slash);
    // If executable lives in <install_root>\bin\plyfs.exe, return <install_root>
    size_t slash2 = bin_dir.find_last_of(L"\\/");
    if (slash2 != std::wstring::npos) {
        std::wstring tail = bin_dir.substr(slash2 + 1);
        for (auto &c : tail) c = static_cast<wchar_t>(std::towlower(c));
        if (tail == L"bin") {
            return update_wide_to_utf8(bin_dir.substr(0, slash2).c_str());
        }
    }
    return update_wide_to_utf8(bin_dir.c_str());
#else
    return {};
#endif
}

inline plyfs::update::InstallMeta load_effective_install_meta() {
    plyfs::update::InstallMeta meta;
    const std::string root = detect_install_root_utf8();
    meta.install_dir = root;
    if (!root.empty()) {
        const std::string meta_path = root + "\\install-meta.json";
        if (plyfs::update::load_install_meta(meta_path, &meta)) {
            if (meta.install_dir.empty()) meta.install_dir = root;
            return meta;
        }
#ifdef _WIN32
        // Heuristic fallback when install-meta.json has not been written yet:
        // presence of dwarfs-backend.dll indicates full-gpl; otherwise mit.
        auto to_w = [](const std::string &s) -> std::wstring {
            int sz = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
            if (sz <= 0) return {};
            std::wstring w(static_cast<size_t>(sz), L'\0');
            MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), sz);
            return w;
        };
        const std::wstring dwarfs_a = to_w(root + "\\bin\\plugins\\dwarfs-backend.dll");
        const std::wstring dwarfs_b = to_w(root + "\\plugins\\dwarfs-backend.dll");
        if (GetFileAttributesW(dwarfs_a.c_str()) != INVALID_FILE_ATTRIBUTES ||
            GetFileAttributesW(dwarfs_b.c_str()) != INVALID_FILE_ATTRIBUTES) {
            meta.edition = "full-gpl";
        } else {
            meta.edition = "mit";
        }
#endif
    }
    return meta;
}

inline void maybe_print_cached_update_hint(const char *current_version,
                                           bool json_mode,
                                           bool zh_ui) {
    if (json_mode || !current_version || !*current_version) return;
#ifdef _WIN32
    const bool is_tty = (_isatty(_fileno(stderr)) != 0);
#else
    const bool is_tty = false;
#endif
    if (!is_tty) return;
    const auto cfg_res = plyfs::config::load_effective_config(false);
    if (cfg_res.config.update_mode == "off") return;
    const std::string st_path = plyfs::update::resolve_update_state_path();
    plyfs::update::UpdateState st;
    if (st_path.empty() || !plyfs::update::load_update_state(st_path, &st)) return;
    const std::string hint = plyfs::update::format_cached_update_hint(
        st, current_version, cfg_res.config.update_mode, is_tty, json_mode, zh_ui);
    if (!hint.empty()) {
        std::fprintf(stderr, "%s", hint.c_str());
    }
}

inline int run_update_cli(const char *cli_name,
                          const char *current_version,
                          int argc,
                          wchar_t **argv,
                          bool zh_ui) {
    bool status_only = false;
    bool check_only = false;
    bool check_bg = false;
    bool apply_elevated = false;
    bool stage_only = false;
    bool yes_flag = false;
    bool json = false;
    bool clear_ignore = false;
    std::string ignore_ver;

    for (int i = 0; i < argc; ++i) {
        if (std::wcscmp(argv[i], L"--status") == 0) status_only = true;
        else if (std::wcscmp(argv[i], L"--check") == 0) check_only = true;
        else if (std::wcscmp(argv[i], L"--check-bg") == 0) check_bg = true;
        else if (std::wcscmp(argv[i], L"--apply-elevated") == 0) apply_elevated = true;
        else if (std::wcscmp(argv[i], L"--stage") == 0) stage_only = true;
        else if (std::wcscmp(argv[i], L"--yes") == 0 || std::wcscmp(argv[i], L"-y") == 0) yes_flag = true;
        else if (std::wcscmp(argv[i], L"--json") == 0) json = true;
        else if (std::wcscmp(argv[i], L"--clear-ignore") == 0) clear_ignore = true;
        else if (std::wcscmp(argv[i], L"--ignore") == 0 && i + 1 < argc) {
            ignore_ver = update_wide_to_utf8(argv[++i]);
        } else if (std::wcscmp(argv[i], L"-h") == 0 || std::wcscmp(argv[i], L"--help") == 0) {
            std::printf(
                zh_ui
                    ? "用法: %s update [--status | --check | --check-bg | --ignore <版本> | --clear-ignore | --stage | --yes] [--json]\n"
                      "  --status         查看当前版本、发行版频道与本地缓存状态（不联网）\n"
                      "  --check          检查并验证 Ed25519 签名更新清单\n"
                      "  --check-bg       静默后台检查（遵循 update.check_interval_hours，可选弹 Toast）\n"
                      "  --ignore <版本>  忽略指定版本的更新提醒\n"
                      "  --clear-ignore   清除已忽略的版本\n"
                      "  --stage          仅下载并校验 SHA-256 暂存安装包，不立即启动安装器\n"
                      "  --yes / -y       校验通过后以静默参数启动安装器\n"
                    : "Usage: %s update [--status | --check | --check-bg | --ignore <ver> | --clear-ignore | --stage | --yes] [--json]\n"
                      "  --status         Show current version, edition/channel, and cached state (offline)\n"
                      "  --check          Fetch and Ed25519-verify the signed update manifest\n"
                      "  --check-bg       Silent background check (honors update.check_interval_hours)\n"
                      "  --ignore <ver>   Ignore notifications for a specific version\n"
                      "  --clear-ignore   Clear ignored version\n"
                      "  --stage          Download & SHA-256 verify installer into staging dir only\n"
                      "  --yes / -y       Launch verified installer silently\n",
                cli_name);
            return 0;
        } else {
            std::fprintf(stderr, "%s: update: unknown option\n", cli_name);
            return 2;
        }
    }

    // In elevated SYSTEM mode, load system config only (never trust user-level config.toml).
    const auto cfg_res = plyfs::config::load_effective_config(apply_elevated);
    const auto &cfg = cfg_res.config;
    const auto meta = load_effective_install_meta();
    const std::string state_path = plyfs::update::resolve_update_state_path();
    plyfs::update::UpdateState state;
    if (!state_path.empty()) {
        (void)plyfs::update::load_update_state(state_path, &state);
    }
    const auto keys = plyfs::update::builtin_trusted_keys();
    const std::string cur_ver = current_version ? current_version : "0.0.0";

    if (!ignore_ver.empty() || clear_ignore) {
        state.ignored_version = clear_ignore ? std::string() : ignore_ver;
        std::string err;
        if (!plyfs::update::save_update_state(state_path, state, &err)) {
            std::fprintf(stderr, "%s: update: failed to save update state: %s\n", cli_name, err.c_str());
            return 1;
        }
        if (json) {
            std::printf("{\"ok\":true,\"command\":\"update\",\"ignored_version\":\"%s\"}\n",
                        update_json_escape(state.ignored_version).c_str());
        } else {
            std::printf(zh_ui ? "已更新忽略版本设置: %s\n" : "Updated ignored_version: %s\n",
                        state.ignored_version.empty() ? "(none)" : state.ignored_version.c_str());
        }
        return 0;
    }

    if (status_only) {
        const std::string manifest_url = plyfs::update::default_manifest_url(meta.edition, cfg.update_channel);
        if (json) {
            std::printf(
                "{\"ok\":true,\"command\":\"update\",\"action\":\"status\","
                "\"current_version\":\"%s\",\"edition\":\"%s\",\"channel\":\"%s\","
                "\"install_mode\":\"%s\",\"update_mode\":\"%s\","
                "\"check_interval_hours\":%u,\"auto_driver\":%s,"
                "\"elevated_updater_registered\":%s,\"trusted_key_count\":%zu,"
                "\"manifest_url\":\"%s\",\"last_checked_unix\":%lld,"
                "\"latest_version\":\"%s\",\"ignored_version\":\"%s\","
                "\"staged_version\":\"%s\"}\n",
                update_json_escape(cur_ver).c_str(),
                update_json_escape(meta.edition).c_str(),
                update_json_escape(cfg.update_channel).c_str(),
                update_json_escape(meta.install_mode).c_str(),
                update_json_escape(cfg.update_mode).c_str(),
                cfg.update_check_interval_hours,
                cfg.update_auto_driver ? "true" : "false",
                meta.elevated_updater_registered ? "true" : "false",
                keys.size(),
                update_json_escape(manifest_url).c_str(),
                static_cast<long long>(state.last_checked_unix),
                update_json_escape(state.latest_version).c_str(),
                update_json_escape(state.ignored_version).c_str(),
                update_json_escape(state.staged_version).c_str());
        } else {
            std::printf("current_version: %s\n", cur_ver.c_str());
            std::printf("edition: %s\n", meta.edition.c_str());
            std::printf("channel: %s\n", cfg.update_channel.c_str());
            std::printf("update_mode: %s (interval=%uh, auto_driver=%s)\n",
                        cfg.update_mode.c_str(),
                        cfg.update_check_interval_hours,
                        cfg.update_auto_driver ? "true" : "false");
            std::printf("elevated_updater_registered: %s\n",
                        meta.elevated_updater_registered ? "true" : "false");
            std::printf("trusted_key_count: %zu\n", keys.size());
            std::printf("manifest_url: %s\n", manifest_url.c_str());
            if (!state.latest_version.empty()) {
                std::printf("cached_latest_version: %s\n", state.latest_version.c_str());
            }
            if (!state.ignored_version.empty()) {
                std::printf("ignored_version: %s\n", state.ignored_version.c_str());
            }
            if (!state.staged_version.empty()) {
                std::printf("staged_version: %s\n", state.staged_version.c_str());
            }
        }
        return 0;
    }

    const int64_t now_unix = static_cast<int64_t>(std::time(nullptr));
    if (check_bg || apply_elevated) {
        if (cfg.update_mode == "off") return 0;
        if (apply_elevated && cfg.update_mode != "auto" && !yes_flag) {
            return 0;
        }
        if (check_bg) {
            const int64_t interval_sec = static_cast<int64_t>(cfg.update_check_interval_hours) * 3600LL;
            if (state.last_checked_unix > 0 && (now_unix - state.last_checked_unix) < interval_sec) {
                return 0;
            }
        }
    }

    if (keys.empty()) {
        const char *msg = zh_ui
            ? "当前构建未内置发布验签公钥（PLYFS_UPDATE_RELEASE_PUBKEY_HEX），无法执行签名更新检查。"
            : "This build has no embedded release verification public keys (PLYFS_UPDATE_RELEASE_PUBKEY_HEX).";
        if (json) {
            std::printf("{\"ok\":false,\"command\":\"update\",\"error\":\"no_trusted_keys\",\"message\":\"%s\"}\n",
                        update_json_escape(msg).c_str());
        } else if (!check_bg) {
            std::fprintf(stderr, "%s: update: %s\n", cli_name, msg);
        }
        return check_bg ? 0 : 1;
    }

    const std::string manifest_url = plyfs::update::default_manifest_url(meta.edition, cfg.update_channel);
    const std::string sig_url = manifest_url + ".sig";
    std::string manifest_bytes, sig_text, http_err;
    if (!plyfs::update::http_get_https_text(manifest_url, &manifest_bytes, &http_err) ||
        !plyfs::update::http_get_https_text(sig_url, &sig_text, &http_err)) {
        if (json) {
            std::printf("{\"ok\":false,\"command\":\"update\",\"error\":\"fetch_failed\",\"message\":\"%s\"}\n",
                        update_json_escape(http_err).c_str());
        } else if (!check_bg) {
            std::fprintf(stderr, "%s: update: failed to fetch manifest (%s): %s\n",
                         cli_name, manifest_url.c_str(), http_err.c_str());
        }
        return check_bg ? 0 : 1;
    }

    const auto eval = plyfs::update::evaluate_signed_update_manifest(
        manifest_bytes, sig_text, keys, meta, cur_ver, cfg.update_channel, "windows-x64", state);

    state.last_checked_unix = now_unix;
    if (eval.decision == plyfs::update::UpdateDecision::UpdateAvailable ||
        eval.decision == plyfs::update::UpdateDecision::UpToDate ||
        eval.decision == plyfs::update::UpdateDecision::Ignored) {
        state.latest_version = eval.manifest.version;
        state.latest_published_at = eval.manifest.published_at;
        state.release_notes_url = eval.manifest.release_notes_url;
        state.requires_driver_upgrade = eval.manifest.requires_driver_upgrade;
        (void)plyfs::update::save_update_state(state_path, state, nullptr);
    }

    if (check_bg) {
        if (eval.decision == plyfs::update::UpdateDecision::UpdateAvailable &&
            cfg.update_mode == "notify") {
            plyfs::update::show_update_toast_notification(
                eval.manifest.version, cur_ver, false, zh_ui);
        }
        return 0;
    }

    if (eval.decision == plyfs::update::UpdateDecision::Rejected) {
        if (json) {
            std::printf("{\"ok\":false,\"command\":\"update\",\"decision\":\"rejected\",\"reason\":\"%s\"}\n",
                        update_json_escape(eval.reason).c_str());
        } else {
            std::fprintf(stderr, "%s: update rejected: %s\n", cli_name, eval.reason.c_str());
        }
        return 1;
    }

    if (check_only || eval.decision != plyfs::update::UpdateDecision::UpdateAvailable) {
        const char *dec_str =
            eval.decision == plyfs::update::UpdateDecision::UpdateAvailable ? "update_available" :
            (eval.decision == plyfs::update::UpdateDecision::Ignored ? "ignored" : "up_to_date");
        if (json) {
            std::printf(
                "{\"ok\":true,\"command\":\"update\",\"decision\":\"%s\","
                "\"current_version\":\"%s\",\"latest_version\":\"%s\","
                "\"verified_key_id\":\"%s\",\"requires_driver_upgrade\":%s,"
                "\"release_notes_url\":\"%s\"}\n",
                dec_str,
                update_json_escape(cur_ver).c_str(),
                update_json_escape(eval.manifest.version).c_str(),
                update_json_escape(eval.verified_key_id).c_str(),
                eval.manifest.requires_driver_upgrade ? "true" : "false",
                update_json_escape(eval.manifest.release_notes_url).c_str());
        } else if (eval.decision == plyfs::update::UpdateDecision::UpdateAvailable) {
            std::printf(zh_ui
                            ? "发现新版本: PlyFS v%s（当前 v%s，验签密钥 %s）\n"
                            : "Update available: PlyFS v%s (current v%s, verified by %s)\n",
                        eval.manifest.version.c_str(), cur_ver.c_str(), eval.verified_key_id.c_str());
            if (!eval.manifest.release_notes_url.empty()) {
                std::printf("release_notes: %s\n", eval.manifest.release_notes_url.c_str());
            }
        } else {
            std::printf(zh_ui ? "当前已是最新版本 (v%s)。\n" : "Already up to date (v%s).\n",
                        cur_ver.c_str());
        }
        return 0;
    }

    // Driver upgrade policy gate: never silently push a kernel driver reboot in background auto mode.
    if (apply_elevated && eval.manifest.requires_driver_upgrade && !cfg.update_auto_driver) {
        stage_only = true;
    }

    // Download verified asset into staging directory and check SHA-256 + size.
    // Anti-LPE: in --apply-elevated mode, MUST stage inside SYSTEM/Admin-only ProgramData directory
    // with Reparse Point rejection and protected DACL (never %TEMP% or user-writable %LOCALAPPDATA%).
    std::string stage_dir;
#ifdef _WIN32
    if (apply_elevated) {
        std::wstring pd_root;
        PWSTR known = nullptr;
        if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramData, 0, nullptr, &known)) && known) {
            pd_root.assign(known);
            CoTaskMemFree(known);
        }
        if (pd_root.empty()) {
            std::fprintf(stderr, "%s: update --apply-elevated: cannot resolve ProgramData\n", cli_name);
            return 1;
        }
        std::wstring plyfs_pd = pd_root + L"\\PlyFS";
        std::wstring prot_stage = plyfs_pd + L"\\updater-staging";
        CreateDirectoryW(plyfs_pd.c_str(), nullptr);
        CreateDirectoryW(prot_stage.c_str(), nullptr);
        const DWORD attr1 = GetFileAttributesW(plyfs_pd.c_str());
        const DWORD attr2 = GetFileAttributesW(prot_stage.c_str());
        if (attr1 == INVALID_FILE_ATTRIBUTES || (attr1 & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
            attr2 == INVALID_FILE_ATTRIBUTES || (attr2 & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            std::fprintf(stderr, "%s: update --apply-elevated: refused reparse point in staging path\n", cli_name);
            return 1;
        }
        BYTE sys_sid[SECURITY_MAX_SID_SIZE]{};
        BYTE adm_sid[SECURITY_MAX_SID_SIZE]{};
        DWORD sys_sz = sizeof(sys_sid), adm_sz = sizeof(adm_sid);
        if (!CreateWellKnownSid(WinLocalSystemSid, nullptr, sys_sid, &sys_sz) ||
            !CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, adm_sid, &adm_sz)) {
            return 1;
        }
        EXPLICIT_ACCESSW ea[2]{};
        ea[0].grfAccessPermissions = GENERIC_ALL;
        ea[0].grfAccessMode = SET_ACCESS;
        ea[0].grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
        ea[0].Trustee.TrusteeForm = TRUSTEE_IS_SID;
        ea[0].Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
        ea[0].Trustee.ptstrName = reinterpret_cast<LPWSTR>(sys_sid);
        ea[1] = ea[0];
        ea[1].Trustee.ptstrName = reinterpret_cast<LPWSTR>(adm_sid);
        PACL dacl = nullptr;
        if (SetEntriesInAclW(2, ea, nullptr, &dacl) != ERROR_SUCCESS || !dacl) {
            return 1;
        }
        const DWORD acl_rc = SetNamedSecurityInfoW(
            prot_stage.data(), SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            nullptr, nullptr, dacl, nullptr);
        LocalFree(dacl);
        if (acl_rc != ERROR_SUCCESS) {
            std::fprintf(stderr, "%s: update --apply-elevated: failed to harden staging ACL (%lu)\n", cli_name, acl_rc);
            return 1;
        }
        stage_dir = update_wide_to_utf8(prot_stage.c_str());
        yes_flag = true;
    } else if (const char *la = std::getenv("LOCALAPPDATA"); la && *la) {
        stage_dir = std::string(la) + "\\PlyFS\\staged-upgrade";
    }
#endif
    if (stage_dir.empty()) stage_dir = ".";
    const std::string dest_path = stage_dir + "\\" + eval.selected_asset.filename;
    uint64_t dl_bytes = 0;
    if (!plyfs::update::http_download_https_file(eval.selected_asset.url, dest_path, &dl_bytes, &http_err)) {
        std::fprintf(stderr, "%s: update download failed: %s\n", cli_name, http_err.c_str());
        return 1;
    }
    std::string ver_err;
    if (!plyfs::update::verify_downloaded_asset(dest_path, eval.selected_asset, &ver_err)) {
#ifdef _WIN32
        std::wstring wd(dest_path.begin(), dest_path.end());
        DeleteFileW(wd.c_str());
#endif
        std::fprintf(stderr, "%s: update verification failed: %s\n", cli_name, ver_err.c_str());
        return 1;
    }

    state.staged_version = eval.manifest.version;
    state.staged_installer_path = dest_path;
    (void)plyfs::update::save_update_state(state_path, state, nullptr);

    if (stage_only) {
        if (json) {
            std::printf("{\"ok\":true,\"command\":\"update\",\"decision\":\"staged\",\"version\":\"%s\",\"path\":\"%s\"}\n",
                        update_json_escape(eval.manifest.version).c_str(),
                        update_json_escape(dest_path).c_str());
        } else {
            std::printf(zh_ui ? "已下载并校验 PlyFS v%s 安装包: %s\n"
                              : "Downloaded & verified PlyFS v%s installer: %s\n",
                        eval.manifest.version.c_str(), dest_path.c_str());
        }
        return 0;
    }

#ifdef _WIN32
    std::wstring wpath;
    {
        int n = MultiByteToWideChar(CP_UTF8, 0, dest_path.data(), static_cast<int>(dest_path.size()), nullptr, 0);
        if (n > 0) {
            wpath.resize(static_cast<size_t>(n));
            MultiByteToWideChar(CP_UTF8, 0, dest_path.data(), static_cast<int>(dest_path.size()), wpath.data(), n);
        }
    }
    std::wstring cmd = L"\"" + wpath + L"\"";
    if (yes_flag) {
        cmd += L" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART";
    }
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    std::vector<wchar_t> cmd_buf(cmd.begin(), cmd.end());
    cmd_buf.push_back(L'\0');
    if (!CreateProcessW(nullptr, cmd_buf.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
        std::fprintf(stderr, "%s: failed to launch installer (%lu)\n", cli_name, GetLastError());
        return 1;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    std::printf(zh_ui ? "已启动已校验的 PlyFS v%s 安装程序。\n"
                      : "Launched verified PlyFS v%s installer.\n",
                eval.manifest.version.c_str());
    return 0;
#else
    return 0;
#endif
}

} // namespace plyfs_cli
