/**
 * @file main.cpp
 *
 * unionfs-win CLI — 通过 VFS Frontend 工厂挂载。
 *
 * Usage:
 *   unionfs-win run -l <lower_dir> -m <mount_point> -f projfs -- <absolute-exe> [arg]
 *   unionfs-win -u <upper_dir> -l <lower_dir> -m <mount_point> [-f auto|winfsp|projfs]
 *   unionfs-win gitfs <enable|stop|repair|mount|checkout|clone> <args...>
 *
 * Examples:
 *   unionfs-win -u C:\upper -l C:\lower -m M:
 *   unionfs-win -u C:\upper -l C:\image.dwarfs -m C:\mount\game -f auto
 *   unionfs-win gitfs enable C:\myrepo
 *   unionfs-win gitfs mount C:\myrepo      （阻塞；Ctrl+C 退出自动卸载）
 *   unionfs-win gitfs checkout C:\myrepo other-branch --force
 *   unionfs-win gitfs clone https://github.com/x/y.git myrepo
 */

#include "backends/common/io_diagnostics.h"
#include "contracts/fastfs_runtime_contract.h"
#include "runtime/config/plyfs_config.h"
#include "runtime/workspace/agent_workspace.h"
#include "unionfs/overlay_diff.h"
#include "vfsbridge/vfsbridge.h"
#include "runtime/mount_plan/format_probe.h"
#include "runtime/mount_plan/container_inspect.h"
#include "runtime/manager/manager_client.h"
#include "runtime/plugin/plugin_loader.h"
#include "runtime/security/volume_mount_reparse.h"
#include "runtime/security/projfs_preflight.h"
#include "runtime/worker/service_owned_frontend_policy.h"
#include "gitfs/cmd.h"
#include "gitfs/host_runtime.h"
#include <windows.h>
#include <stdio.h>
#include <shellapi.h>
#include <atomic>
#include <memory>
#include <string>
#include <vector>

#define PROGNAME "unionfs-win"

static void usage();

namespace {

static void append_plugin(std::vector<std::wstring> *names,
                          const wchar_t *name) {
    fastfs::runtime::PluginLoader::append_allowed_name(names, name);
}

static void load_plugins(const std::vector<std::wstring> &names) {
    static std::unique_ptr<fastfs::runtime::PluginLoader> loader;
    if (!loader) {
        const std::wstring plugin_dir =
            fastfs::runtime::PluginLoader::executable_plugin_directory();
        if (plugin_dir.empty()) return;
        loader = std::make_unique<fastfs::runtime::PluginLoader>(plugin_dir);
    }
    for (const std::wstring &name : names) {
        fastfs::runtime::PluginLoadResult result;
        std::string error;
        if (!loader->load_fixed(name, true, &result, &error) && !error.empty()) {
            fprintf(stderr, "%s: plugin load rejected: %ls (%s)\n",
                    PROGNAME, name.c_str(), error.c_str());
        }
    }
}

static bool append_lower_plugins(const std::vector<std::wstring> &lowers,
                                 std::vector<std::wstring> *plugins,
                                 std::string *error_out) {
    for (const std::wstring &lower : lowers) {
        BackendPlan plan;
        std::string probe_error;
        if (!vfsbridge_resolve_backend(lower, &plan, &probe_error)) {
            if (error_out)
                *error_out = probe_error;
            return false;
        }
        const wchar_t *plugin = !plan.plugin_dll.empty()
            ? plan.plugin_dll.c_str()
            : vfsbridge_backend_plugin_name(plan.backend);
        if (plugin)
            append_plugin(plugins, plugin);
    }
    return true;
}

static void load_plugins_for_gitfs() {
    std::vector<std::wstring> plugins;
    append_plugin(&plugins, L"projfs-frontend.dll");
    // FG-W4 多前端等价性对照：FASTGIT_FRONTEND 指定的其它前端插件一并加载
    // （MIT-only 包会被 allowlist 排除 → 加载被拒 → mount 时明确报
    //  "frontend not registered"，**不静默回退**到 ProjFS）
    {
        wchar_t buf[32] = {};
        DWORD n = GetEnvironmentVariableW(L"FASTGIT_FRONTEND", buf, 32);
        if (n > 0 && n < 32) {
            const std::wstring want = buf;
            if (want == L"dokan")
                append_plugin(&plugins, L"dokany-frontend.dll");
            else if (want == L"winfsp")
                append_plugin(&plugins, L"winfsp-frontend.dll");
        }
    }
    append_plugin(&plugins, L"git-backend.dll");
    load_plugins(plugins);
}

static int run_manager_command(int argc, wchar_t **argv)
{
    fastfs::manager::ProductManagerRunConfig config;
    bool separator = false;
    bool have_lower = false;
    bool have_mount = false;
    bool have_frontend = false;
    std::vector<std::wstring> program;
    for (int index = 0; index < argc; ++index) {
        if (!separator) {
            if (wcscmp(argv[index], L"--") == 0) {
                separator = true;
            } else if (wcscmp(argv[index], L"-l") == 0 && index + 1 < argc) {
                config.source = argv[++index];
                have_lower = true;
            } else if (wcscmp(argv[index], L"-m") == 0 && index + 1 < argc) {
                config.mount_point = argv[++index];
                have_mount = true;
            } else if (wcscmp(argv[index], L"-f") == 0 && index + 1 < argc) {
                have_frontend = wcscmp(argv[++index], L"projfs") == 0;
                if (!have_frontend) {
                    fprintf(stderr, "%s: run 当前只支持 -f projfs\n", PROGNAME);
                    return 2;
                }
            } else if (wcscmp(argv[index], L"--wait") == 0) {
                /* WAIT_FOR_EXIT 是首个产品契约的固定语义。 */
            } else {
                fprintf(stderr, "%s: run 参数无效，程序参数必须放在 -- 后\n", PROGNAME);
                usage();
                return 2;
            }
        } else {
            program.emplace_back(argv[index]);
        }
    }
    if (!have_lower || !have_mount || !have_frontend || program.empty() ||
        program.size() > 2) {
        fprintf(stderr, "%s: run 需要 lower、mount、projfs 和一个可执行文件（最多一个参数）\n",
                PROGNAME);
        usage();
        return 2;
    }
    config.executable_path = program[0];
    if (program.size() == 2) config.argument = program[1];

    fastfs::manager::ProductManagerRunResult result;
    std::string error;
    if (!fastfs::manager::run_product_manager_entry(config, &result, &error)) {
        fprintf(stderr, "%s: Manager run failed: %s\n",
                PROGNAME,
                error.empty() ? "unknown error" : error.c_str());
        return 1;
    }
    fprintf(stdout, "%s: Manager %s, MOUNT READY, reconnect STATUS RUNNING\n",
            PROGNAME,
            result.manager_started ? "started" : "reused");
    fprintf(stdout, "%s: RUN STOPPED exit=%lu\n",
            PROGNAME,
            static_cast<unsigned long>(result.run_reply.exit_code));
    fprintf(stdout, "%s: UNMOUNT STOPPED\n", PROGNAME);
    return static_cast<int>(result.run_reply.exit_code);
}

} // namespace

static void usage() {
    fprintf(stderr,
        "usage: %s [-u <upper_dir>] -l <lower_dir> -m <mount_point> [-f auto|winfsp|projfs|dokan]\n"
        "       %s inspect <source> [--slot <N>] [--allow-remote] [--plugins-dir <dir>] [--stats] [--json]\n"
        "       %s doctor [--json]\n"
        "       %s cleanup-shadow <directory> [--dry-run] [--json]\n"
        "       %s export-diff -u <upper> [-l <lower>]... -o <out> [--format auto|dir|zip] [--json]\n"
        "       %s apply-diff --diff <diff_path> -u <upper> [--json]\n"
        "       %s repack -l <lower>... (-u <upper> | --diff <diff_path>) -o <out> [--format auto|dir|zip|dwarfs] [--mkdwarfs <exe>] [--json]\n"
        "       %s workspace <create|list|status|restore|snapshot|rollback|export-diff|destroy> <args...>\n"
        "       %s gitfs <enable|stop|repair|mount|checkout|clone> <args...>\n"
        "       %s run -l <lower> -m <mount> -f projfs -- <absolute-exe> [arg]\n"
        "\n"
        "快速开始（ProjFS/Auto 只读挂载可省略 -u）：\n"
        "  %s inspect <image_path>           零驱动穿透容器/分区查看内部结构\n"
        "  %s -l <image_path> -m <mount_dir> 使用 ProjFS 快速只读挂载（自动绑定 <mount_dir>）\n"
        "\n"
        "诊断与清理：\n"
        "  doctor [--json]                   检查 Client-ProjFS 运行前提并给出一键启用命令\n"
        "  cleanup-shadow <dir> [--dry-run]  安全清理异常退出残留的未水合 ProjFS placeholder 与根重解析标签\n"
        "\n"
        "options:\n"
        "  -u Directory   [upper (writable) directory (optional; omit for readonly on auto/dokan/winfsp)]\n"
        "  -l Path        [lower (read-only) directory or image]\n"
        "  -m MountPoint  [X:|*|directory]\n"
        "  -f Type        [frontend: auto|winfsp|projfs|dokan (default auto)]\n"
        "  --backend Name [upper backend name (default ntfs; e.g. fat for writable image)]\n"
        "\n"
        "gitfs 子命令（fastgit 生命周期 + 端到端，M1-M4，详见 gitfs --help）:\n"
        "  enable/stop/repair/mount <repo>  生命周期（M1/M2）\n"
        "  checkout <repo> <target> [--force]   切分支（M3-3 拦截）\n"
        "  clone <url> [<dir>]              克隆 + 启用 + 挂载（M3-4）\n",
        PROGNAME, PROGNAME, PROGNAME, PROGNAME, PROGNAME, PROGNAME, PROGNAME, PROGNAME, PROGNAME, PROGNAME, PROGNAME, PROGNAME
    );
}

static int run_inspect_command(int argc, wchar_t **argv) {
    bool json = false;
    bool show_stats = false;
    InspectOptions opts;
    std::wstring source;
    for (int i = 0; i < argc; ++i) {
        if (wcscmp(argv[i], L"--help") == 0 || wcscmp(argv[i], L"-h") == 0) {
            usage();
            return 0;
        }
        if (wcscmp(argv[i], L"--json") == 0) {
            json = true;
            continue;
        }
        if (wcscmp(argv[i], L"--stats") == 0) {
            show_stats = true;
            continue;
        }
        if (wcscmp(argv[i], L"--allow-remote") == 0) {
            opts.allow_remote_http = true;
            continue;
        }
        if (wcscmp(argv[i], L"--slot") == 0) {
            if (i + 1 >= argc || opts.has_slot_override || !argv[i + 1][0]) {
                fprintf(stderr, "%s: inspect --slot 参数无效或重复\n", PROGNAME);
                return 2;
            }
            const wchar_t *sv = argv[++i];
            unsigned long long acc = 0;
            for (const wchar_t *p = sv; *p; ++p) {
                if (*p < L'0' || *p > L'9') {
                    fprintf(stderr, "%s: inspect --slot 必须为非负整数\n", PROGNAME);
                    return 2;
                }
                acc = acc * 10ULL + static_cast<unsigned long long>(*p - L'0');
                if (acc > 0x7FFFFFFFULL) {
                    fprintf(stderr, "%s: inspect --slot 超出范围\n", PROGNAME);
                    return 2;
                }
            }
            opts.slot_override = static_cast<int>(acc);
            opts.has_slot_override = true;
            continue;
        }
        if (wcscmp(argv[i], L"--plugins-dir") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "%s: inspect --plugins-dir 缺少目录参数\n", PROGNAME);
                return 2;
            }
            opts.plugins_dir = argv[++i];
            continue;
        }
        if (argv[i][0] != L'-' && source.empty()) {
            source = argv[i];
            continue;
        }
        fprintf(stderr, "%s: inspect 参数无效\n", PROGNAME);
        usage();
        return 2;
    }
    if (source.empty()) {
        fprintf(stderr, "%s: inspect 缺少 source\n", PROGNAME);
        usage();
        return 2;
    }

    InspectResult res;
    std::string err;
    if (!fastfs_inspect_source(source, opts, &res, &err)) {
        if (json) {
            std::string esc_err;
            for (unsigned char c : err) {
                if (c == '\"') esc_err += "\\\"";
                else if (c == '\\') esc_err += "\\\\";
                else if (c == '\n') esc_err += "\\n";
                else if (c == '\r') esc_err += "\\r";
                else if (c >= 0x20u) esc_err.push_back(static_cast<char>(c));
            }
            printf("{\"ok\":false,\"command\":\"inspect\",\"error\":\"inspect_failed\",\"message\":\"%s\"}\n",
                   esc_err.c_str());
        }
        fprintf(stderr, "%s: inspect failed: %s\n", PROGNAME, err.c_str());
        return 4;
    }
    if (json) {
        std::string out = fastfs_format_inspect_json(res);
        if (show_stats && !out.empty() && out.back() == '}') {
            const auto snap = unionfs_backends::global_io_diagnostics().snapshot();
            out.pop_back();
            out += ",\"io_counters\":" + unionfs_backends::format_io_diagnostics_json(snap) + "}";
        }
        fwrite(out.data(), 1, out.size(), stdout);
        putchar('\n');
    } else {
        const std::string out = fastfs_format_inspect_text(res);
        fwrite(out.data(), 1, out.size(), stdout);
        if (show_stats) {
            const auto snap = unionfs_backends::global_io_diagnostics().snapshot();
            const std::string stats_txt = unionfs_backends::format_io_diagnostics_summary(snap);
            putchar('\n');
            fwrite(stats_txt.data(), 1, stats_txt.size(), stdout);
        }
    }
    return 0;
}

static std::string escape_json_str(const std::string &s) {
    std::string out;
    for (unsigned char c : s) {
        if (c == '\"') out += "\\\"";
        else if (c == '\\') out += "\\\\";
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c >= 0x20u) out.push_back(static_cast<char>(c));
    }
    return out;
}

static int print_diff_cli_error(bool json, const char *cmd, const std::string &err) {
    if (json) {
        printf("{\"ok\":false,\"command\":\"%s\",\"error\":\"diff_failed\",\"message\":\"%s\"}\n",
               cmd, escape_json_str(err).c_str());
    }
    fprintf(stderr, "%s: %s failed: %s\n", PROGNAME, cmd, err.c_str());
    return 4;
}

static int run_doctor_command(int argc, wchar_t **argv) {
    bool json = false;
    for (int i = 0; i < argc; ++i) {
        if (wcscmp(argv[i], L"--help") == 0 || wcscmp(argv[i], L"-h") == 0) {
            usage();
            return 0;
        }
        if (wcscmp(argv[i], L"--json") == 0) {
            json = true;
            continue;
        }
        fprintf(stderr, "%s: doctor 参数无效\n", PROGNAME);
        return 2;
    }
    const auto rep = fastfs::security::probe_projfs_environment();
    const std::string hint = fastfs::security::format_projfs_remediation_hint(rep);
    if (json) {
        printf(
            "{\"ok\":%s,\"command\":\"doctor\",\"projfs_ready\":%s,"
            "\"dll_present\":%s,\"driver_present\":%s,"
            "\"service_registered\":%s,\"service_running\":%s,"
            "\"service_state_unknown\":%s,\"service_state\":%lu,"
            "\"remediation\":\"%s\"}\n",
            rep.ready() ? "true" : "false",
            rep.ready() ? "true" : "false",
            rep.dll_present ? "true" : "false",
            rep.driver_present ? "true" : "false",
            rep.service_registered ? "true" : "false",
            rep.service_running ? "true" : "false",
            rep.service_state_unknown ? "true" : "false",
            static_cast<unsigned long>(rep.service_current_state),
            escape_json_str(hint).c_str());
    } else {
        printf("projfs_ready: %s\ndll_present: %s\ndriver_present: %s\n"
               "service_registered: %s\nservice_running: %s\n%s\n",
               rep.ready() ? "true" : "false",
               rep.dll_present ? "true" : "false",
               rep.driver_present ? "true" : "false",
               rep.service_registered ? "true" : "false",
               rep.service_running ? "true" : "false",
               hint.c_str());
    }
    return rep.ready() ? 0 : 1;
}

static int run_cleanup_shadow_command(int argc, wchar_t **argv) {
    bool json = false;
    bool dry_run = false;
    std::wstring target;
    for (int i = 0; i < argc; ++i) {
        if (wcscmp(argv[i], L"--help") == 0 || wcscmp(argv[i], L"-h") == 0) {
            usage();
            return 0;
        }
        if (wcscmp(argv[i], L"--json") == 0) { json = true; continue; }
        if (wcscmp(argv[i], L"--dry-run") == 0) { dry_run = true; continue; }
        if (argv[i][0] != L'-' && target.empty()) { target = argv[i]; continue; }
        fprintf(stderr, "%s: cleanup-shadow 参数无效\n", PROGNAME);
        return 2;
    }
    if (target.empty()) {
        fprintf(stderr, "%s: cleanup-shadow 缺少 <directory>\n", PROGNAME);
        return 2;
    }
    fastfs::security::ProjFsShadowCleanupReport rep{};
    std::string err;
    if (!fastfs::security::cleanup_stale_projfs_shadow(target, dry_run, &rep, &err)) {
        if (json) {
            printf("{\"ok\":false,\"command\":\"cleanup-shadow\",\"error\":\"cleanup_failed\",\"message\":\"%s\"}\n",
                   escape_json_str(err).c_str());
        }
        fprintf(stderr, "%s: cleanup-shadow failed: %s\n", PROGNAME, err.c_str());
        return 1;
    }
    if (json) {
        printf(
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
        printf("cleanup-shadow ok (%s): placeholders=%zu tombstones=%zu virtual_dirs=%zu "
               "root_reparse_cleared=%s preserved_user_files=%zu\n",
               rep.dry_run ? "dry-run" : "applied",
               rep.removed_placeholders, rep.removed_tombstones,
               rep.removed_empty_virtual_dirs,
               rep.root_reparse_cleared ? "true" : "false",
               rep.preserved_full_files);
    }
    return 0;
}

static bool open_lower_backends_for_cli(const std::vector<std::wstring> &lower_paths,
                                        std::vector<std::unique_ptr<Backend>> *owned_out,
                                        std::string *error_out) {
    owned_out->clear();
    if (lower_paths.empty()) return true;
    std::vector<std::wstring> plugins;
    if (!append_lower_plugins(lower_paths, &plugins, error_out)) {
        return false;
    }
    load_plugins(plugins);
    for (const auto &lp : lower_paths) {
        BackendPlan plan;
        if (!vfsbridge_resolve_backend(lp, &plan, error_out)) {
            return false;
        }
        const std::string bk_name = !plan.backend_name.empty()
            ? plan.backend_name
            : std::string(vfsbridge_backend_type_name(plan.backend));
        const std::wstring &effective_lp =
            !plan.effective_source_path.empty() ? plan.effective_source_path : lp;
        auto bk = vfsbridge_create_backend_by_name(bk_name, effective_lp);
        if (!bk) {
            if (error_out) *error_out = "failed to open lower backend: " + bk_name;
            return false;
        }
        owned_out->push_back(std::move(bk));
    }
    return true;
}

static int run_export_diff_command(int argc, wchar_t **argv) {
    bool json = false;
    std::wstring upper_dir;
    std::vector<std::wstring> lower_dirs;
    std::wstring output_path;
    fastfs::diff::DiffPackageFormat fmt = fastfs::diff::DiffPackageFormat::Auto;

    for (int i = 0; i < argc; ++i) {
        if (wcscmp(argv[i], L"--help") == 0 || wcscmp(argv[i], L"-h") == 0) {
            usage();
            return 0;
        }
        if (wcscmp(argv[i], L"--json") == 0) {
            json = true;
            continue;
        }
        if (wcscmp(argv[i], L"-u") == 0 && i + 1 < argc) {
            upper_dir = argv[++i];
            continue;
        }
        if (wcscmp(argv[i], L"-l") == 0 && i + 1 < argc) {
            lower_dirs.push_back(argv[++i]);
            continue;
        }
        if (wcscmp(argv[i], L"-o") == 0 && i + 1 < argc) {
            output_path = argv[++i];
            continue;
        }
        if (wcscmp(argv[i], L"--format") == 0 && i + 1 < argc) {
            std::wstring v = argv[++i];
            if (v == L"auto") fmt = fastfs::diff::DiffPackageFormat::Auto;
            else if (v == L"dir") fmt = fastfs::diff::DiffPackageFormat::Dir;
            else if (v == L"zip") fmt = fastfs::diff::DiffPackageFormat::Zip;
            else { usage(); return 2; }
            continue;
        }
        fprintf(stderr, "%s: export-diff 参数无效\n", PROGNAME);
        usage();
        return 2;
    }
    if (upper_dir.empty() || output_path.empty()) {
        fprintf(stderr, "%s: export-diff 需要 -u <upper> 与 -o <out>\n", PROGNAME);
        return 2;
    }

    std::vector<std::unique_ptr<Backend>> owned_lowers;
    std::string err;
    if (!open_lower_backends_for_cli(lower_dirs, &owned_lowers, &err)) {
        return print_diff_cli_error(json, "export-diff", err);
    }

    fastfs::diff::ExportDiffOptions opts;
    opts.upper_dir = upper_dir;
    opts.output_path = output_path;
    opts.format = fmt;
    for (const auto &b : owned_lowers) opts.lowers.push_back(b.get());

    fastfs::diff::DiffManifest manifest;
    if (!fastfs::diff::export_overlay_diff(opts, &manifest, &err)) {
        return print_diff_cli_error(json, "export-diff", err);
    }

    if (json) {
        const std::string mjson = fastfs::diff::format_diff_manifest_json(manifest);
        printf("{\"ok\":true,\"command\":\"export-diff\",\"manifest\":%s}\n", mjson.c_str());
    } else {
        printf("export-diff ok: files=%zu deleted=%zu opaque=%zu dirs=%zu sparse_cow=%llu bytes=%llu\n",
               manifest.files.size(), manifest.deleted.size(),
               manifest.opaque_dirs.size(), manifest.created_dirs.size(),
               static_cast<unsigned long long>(manifest.sparse_cow_materialized),
               static_cast<unsigned long long>(manifest.total_payload_bytes));
    }
    return 0;
}

static int run_apply_diff_command(int argc, wchar_t **argv) {
    bool json = false;
    std::wstring diff_path;
    std::wstring upper_dir;

    for (int i = 0; i < argc; ++i) {
        if (wcscmp(argv[i], L"--help") == 0 || wcscmp(argv[i], L"-h") == 0) {
            usage();
            return 0;
        }
        if (wcscmp(argv[i], L"--json") == 0) {
            json = true;
            continue;
        }
        if (wcscmp(argv[i], L"--diff") == 0 && i + 1 < argc) {
            diff_path = argv[++i];
            continue;
        }
        if (wcscmp(argv[i], L"-u") == 0 && i + 1 < argc) {
            upper_dir = argv[++i];
            continue;
        }
        fprintf(stderr, "%s: apply-diff 参数无效\n", PROGNAME);
        usage();
        return 2;
    }
    if (diff_path.empty() || upper_dir.empty()) {
        fprintf(stderr, "%s: apply-diff 需要 --diff <diff_path> 与 -u <upper>\n", PROGNAME);
        return 2;
    }

    fastfs::diff::ApplyDiffSummary summary;
    std::string err;
    if (!fastfs::diff::apply_overlay_diff(diff_path, upper_dir, &summary, &err)) {
        return print_diff_cli_error(json, "apply-diff", err);
    }

    if (json) {
        const std::string sjson = fastfs::diff::format_apply_summary_json(summary);
        printf("%s\n", sjson.c_str());
    } else {
        printf("apply-diff ok: files=%llu whiteouts=%llu opaque=%llu dirs=%llu bytes=%llu\n",
               static_cast<unsigned long long>(summary.files_written),
               static_cast<unsigned long long>(summary.whiteouts_applied),
               static_cast<unsigned long long>(summary.opaque_dirs_applied),
               static_cast<unsigned long long>(summary.dirs_created),
               static_cast<unsigned long long>(summary.bytes_written));
    }
    return 0;
}

static int run_repack_command(int argc, wchar_t **argv) {
    bool json = false;
    std::vector<std::wstring> lower_dirs;
    std::wstring upper_dir;
    std::wstring diff_path;
    std::wstring output_path;
    std::wstring mkdwarfs_exe;
    fastfs::diff::RepackFormat fmt = fastfs::diff::RepackFormat::Auto;

    for (int i = 0; i < argc; ++i) {
        if (wcscmp(argv[i], L"--help") == 0 || wcscmp(argv[i], L"-h") == 0) {
            usage();
            return 0;
        }
        if (wcscmp(argv[i], L"--json") == 0) {
            json = true;
            continue;
        }
        if (wcscmp(argv[i], L"-l") == 0 && i + 1 < argc) {
            lower_dirs.push_back(argv[++i]);
            continue;
        }
        if (wcscmp(argv[i], L"-u") == 0 && i + 1 < argc) {
            upper_dir = argv[++i];
            continue;
        }
        if (wcscmp(argv[i], L"--diff") == 0 && i + 1 < argc) {
            diff_path = argv[++i];
            continue;
        }
        if (wcscmp(argv[i], L"-o") == 0 && i + 1 < argc) {
            output_path = argv[++i];
            continue;
        }
        if (wcscmp(argv[i], L"--mkdwarfs") == 0 && i + 1 < argc) {
            mkdwarfs_exe = argv[++i];
            continue;
        }
        if (wcscmp(argv[i], L"--format") == 0 && i + 1 < argc) {
            std::wstring v = argv[++i];
            if (v == L"auto") fmt = fastfs::diff::RepackFormat::Auto;
            else if (v == L"dir") fmt = fastfs::diff::RepackFormat::Dir;
            else if (v == L"zip") fmt = fastfs::diff::RepackFormat::Zip;
            else if (v == L"dwarfs") fmt = fastfs::diff::RepackFormat::Dwarfs;
            else { usage(); return 2; }
            continue;
        }
        fprintf(stderr, "%s: repack 参数无效\n", PROGNAME);
        usage();
        return 2;
    }
    if (lower_dirs.empty() || output_path.empty() || (upper_dir.empty() == diff_path.empty())) {
        fprintf(stderr, "%s: repack 需要 -l <lower>...、-o <out> 与 (-u <upper> | --diff <diff>)\n", PROGNAME);
        return 2;
    }

    std::vector<std::unique_ptr<Backend>> owned_lowers;
    std::string err;
    if (!open_lower_backends_for_cli(lower_dirs, &owned_lowers, &err)) {
        return print_diff_cli_error(json, "repack", err);
    }

    fastfs::diff::RepackOptions opts;
    opts.upper_dir = upper_dir;
    opts.diff_path = diff_path;
    opts.output_path = output_path;
    opts.format = fmt;
    opts.mkdwarfs_exe = mkdwarfs_exe;
    for (const auto &b : owned_lowers) opts.lowers.push_back(b.get());

    fastfs::diff::RepackSummary summary;
    if (!fastfs::diff::repack_overlay_baseline(opts, &summary, &err)) {
        return print_diff_cli_error(json, "repack", err);
    }

    if (json) {
        const std::string sjson = fastfs::diff::format_repack_summary_json(summary);
        printf("%s\n", sjson.c_str());
    } else {
        printf("repack ok: format=%s dirs=%llu files=%llu bytes=%llu\n",
               summary.format_name.c_str(),
               static_cast<unsigned long long>(summary.dirs_written),
               static_cast<unsigned long long>(summary.files_written),
               static_cast<unsigned long long>(summary.total_bytes_written));
    }
    return 0;
}

static bool load_workspace_plugins(const fastfs::workspace::WorkspaceSessionInfo &info,
                                   std::string *error_out) {
    std::vector<std::wstring> plugins;
    if (!info.git_repo_path.empty()) {
        append_plugin(&plugins, L"git-backend.dll");
    }
    std::vector<std::wstring> lowers;
    lowers.reserve(info.mounts.size());
    for (const auto &m : info.mounts) lowers.push_back(m.source_path);
    if (!append_lower_plugins(lowers, &plugins, error_out)) {
        return false;
    }
    load_plugins(plugins);
    return true;
}

static bool load_workspace_plugins_by_id(const std::wstring &root,
                                         const std::string &session_id,
                                         std::string *error_out) {
    fastfs::workspace::WorkspaceSessionInfo info{};
    if (!fastfs::workspace::inspect_workspace(root, session_id, &info, error_out)) {
        return false;
    }
    return load_workspace_plugins(info, error_out);
}

static int run_workspace_command(int argc, wchar_t **argv) {
    if (argc < 1) {
        usage();
        return 2;
    }
    const std::wstring sub = argv[0];
    bool json = false;
    std::wstring root, spec_path, repo, out_dir, fmt_w = L"zip";
    std::string id, label, snap_name;
    std::vector<fastfs::workspace::WorkspaceMountSpec> cli_mounts;

    auto w_to_u8 = [](const std::wstring &ws, std::string *out) {
        out->clear();
        if (ws.empty()) return true;
        int n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, ws.data(),
                                    static_cast<int>(ws.size()), nullptr, 0, nullptr, nullptr);
        if (n <= 0) return false;
        out->resize(static_cast<size_t>(n));
        return WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, ws.data(),
                                   static_cast<int>(ws.size()), out->data(), n, nullptr, nullptr) == n;
    };

    for (int i = 1; i < argc; ++i) {
        if (wcscmp(argv[i], L"--help") == 0 || wcscmp(argv[i], L"-h") == 0) {
            usage();
            return 0;
        }
        if (wcscmp(argv[i], L"--json") == 0) { json = true; continue; }
        if (wcscmp(argv[i], L"--root") == 0 && i + 1 < argc) { root = argv[++i]; continue; }
        if (wcscmp(argv[i], L"--spec") == 0 && i + 1 < argc) { spec_path = argv[++i]; continue; }
        if (wcscmp(argv[i], L"--repo") == 0 && i + 1 < argc) { repo = argv[++i]; continue; }
        if (wcscmp(argv[i], L"-o") == 0 && i + 1 < argc) { out_dir = argv[++i]; continue; }
        if (wcscmp(argv[i], L"--format") == 0 && i + 1 < argc) { fmt_w = argv[++i]; continue; }
        if (wcscmp(argv[i], L"--id") == 0 && i + 1 < argc) {
            if (!w_to_u8(argv[++i], &id)) return 2;
            continue;
        }
        if (wcscmp(argv[i], L"--label") == 0 && i + 1 < argc) {
            if (!w_to_u8(argv[++i], &label)) return 2;
            continue;
        }
        if (wcscmp(argv[i], L"--name") == 0 && i + 1 < argc) {
            if (!w_to_u8(argv[++i], &snap_name)) return 2;
            continue;
        }
        if (wcscmp(argv[i], L"--mount") == 0 && i + 1 < argc) {
            std::wstring raw = argv[++i];
            const size_t eq = raw.find(L'=');
            if (eq == std::wstring::npos || eq == 0) {
                fprintf(stderr, "%s: --mount 需要 <name>=<path>[:ro]\n", PROGNAME);
                return 2;
            }
            fastfs::workspace::WorkspaceMountSpec ms{};
            if (!w_to_u8(raw.substr(0, eq), &ms.name)) return 2;
            std::wstring rhs = raw.substr(eq + 1u);
            if (rhs.size() > 3u && rhs.compare(rhs.size() - 3u, 3u, L":ro") == 0) {
                ms.readonly = true;
                rhs.resize(rhs.size() - 3u);
            }
            ms.source_path = std::move(rhs);
            cli_mounts.push_back(std::move(ms));
            continue;
        }
        fprintf(stderr, "%s: workspace 参数无效\n", PROGNAME);
        return 2;
    }

    std::string err;
    if (sub == L"create") {
        fastfs::workspace::WorkspaceSpec spec{};
        if (!spec_path.empty()) {
            if (!fastfs::workspace::parse_workspace_spec_file(spec_path, &spec, &err)) {
                return print_diff_cli_error(json, "workspace-create", err);
            }
        }
        spec.workspace_root = root;
        if (!id.empty()) spec.session_id = id;
        if (!label.empty()) spec.label = label;
        if (!repo.empty()) spec.git_repo_path = repo;
        if (!cli_mounts.empty()) spec.mounts.insert(spec.mounts.end(), cli_mounts.begin(), cli_mounts.end());

        fastfs::workspace::WorkspaceSessionInfo info{};
        if (!fastfs::workspace::create_workspace(spec, &info, &err)) {
            return print_diff_cli_error(json, "workspace-create", err);
        }
        if (json) {
            printf("{\"ok\":true,\"command\":\"workspace-create\",\"workspace\":%s}\n",
                   fastfs::workspace::format_workspace_info_json(info).c_str());
        } else {
            printf("workspace created: id=%s state=%s mounts=%zu\n",
                   info.session_id.c_str(), info.state.c_str(), info.mounts.size());
        }
        return 0;
    }
    if (sub == L"list") {
        std::vector<fastfs::workspace::WorkspaceSessionInfo> list;
        if (!fastfs::workspace::list_workspaces(root, &list, &err)) {
            return print_diff_cli_error(json, "workspace-list", err);
        }
        if (json) {
            printf("%s\n", fastfs::workspace::format_workspace_list_json(list).c_str());
        } else {
            printf("workspaces=%zu\n", list.size());
            for (const auto &w : list) {
                printf("  %s [%s] label=%s snapshots=%zu\n",
                       w.session_id.c_str(), w.state.c_str(),
                       w.label.c_str(), w.snapshots.size());
            }
        }
        return 0;
    }
    if (sub == L"status") {
        fastfs::workspace::WorkspaceSessionInfo info{};
        if (!fastfs::workspace::inspect_workspace(root, id, &info, &err)) {
            return print_diff_cli_error(json, "workspace-status", err);
        }
        if (json) {
            printf("{\"ok\":true,\"command\":\"workspace-status\",\"workspace\":%s}\n",
                   fastfs::workspace::format_workspace_info_json(info).c_str());
        } else {
            printf("workspace %s state=%s snapshots=%zu\n",
                   info.session_id.c_str(), info.state.c_str(), info.snapshots.size());
        }
        return 0;
    }
    if (sub == L"restore") {
        if (!load_workspace_plugins_by_id(root, id, &err)) {
            return print_diff_cli_error(json, "workspace-restore", err);
        }
        fastfs::workspace::WorkspaceSessionInfo info{};
        if (!fastfs::workspace::restore_workspace(root, id, &info, &err)) {
            return print_diff_cli_error(json, "workspace-restore", err);
        }
        if (json) {
            printf("{\"ok\":true,\"command\":\"workspace-restore\",\"workspace\":%s}\n",
                   fastfs::workspace::format_workspace_info_json(info).c_str());
        } else {
            printf("workspace restored: %s\n", info.session_id.c_str());
        }
        return 0;
    }
    if (sub == L"snapshot") {
        if (!load_workspace_plugins_by_id(root, id, &err)) {
            return print_diff_cli_error(json, "workspace-snapshot", err);
        }
        fastfs::workspace::WorkspaceSnapshotRecord rec{};
        if (!fastfs::workspace::snapshot_workspace(root, id, snap_name, &rec, &err)) {
            return print_diff_cli_error(json, "workspace-snapshot", err);
        }
        if (json) {
            printf("{\"ok\":true,\"command\":\"workspace-snapshot\",\"session_id\":\"%s\",\"snapshot\":\"%s\",\"code_files\":%llu,\"mount_files\":%llu}\n",
                   escape_json_str(id).c_str(), escape_json_str(rec.name).c_str(),
                   static_cast<unsigned long long>(rec.code_files),
                   static_cast<unsigned long long>(rec.mount_files));
        } else {
            printf("workspace snapshot ok: %s/%s (code=%llu mount=%llu)\n",
                   id.c_str(), rec.name.c_str(),
                   static_cast<unsigned long long>(rec.code_files),
                   static_cast<unsigned long long>(rec.mount_files));
        }
        return 0;
    }
    if (sub == L"rollback") {
        if (!fastfs::workspace::rollback_workspace(root, id, snap_name, &err)) {
            return print_diff_cli_error(json, "workspace-rollback", err);
        }
        if (json) {
            printf("{\"ok\":true,\"command\":\"workspace-rollback\",\"session_id\":\"%s\",\"snapshot\":\"%s\"}\n",
                   escape_json_str(id).c_str(), escape_json_str(snap_name).c_str());
        } else {
            printf("workspace rollback ok: %s -> %s\n", id.c_str(), snap_name.c_str());
        }
        return 0;
    }
    if (sub == L"export-diff") {
        if (!load_workspace_plugins_by_id(root, id, &err)) {
            return print_diff_cli_error(json, "workspace-export-diff", err);
        }
        const bool zip_fmt = (fmt_w != L"dir");
        if (!fastfs::workspace::export_workspace_diff(root, id, out_dir, zip_fmt, &err)) {
            return print_diff_cli_error(json, "workspace-export-diff", err);
        }
        if (json) {
            printf("{\"ok\":true,\"command\":\"workspace-export-diff\",\"session_id\":\"%s\",\"format\":\"%s\"}\n",
                   escape_json_str(id).c_str(), zip_fmt ? "zip" : "dir");
        } else {
            printf("workspace export-diff ok: %s (%s)\n", id.c_str(), zip_fmt ? "zip" : "dir");
        }
        return 0;
    }
    if (sub == L"destroy") {
        if (!fastfs::workspace::destroy_workspace(root, id, &err)) {
            return print_diff_cli_error(json, "workspace-destroy", err);
        }
        if (json) {
            printf("{\"ok\":true,\"command\":\"workspace-destroy\",\"session_id\":\"%s\"}\n",
                   escape_json_str(id).c_str());
        } else {
            printf("workspace destroyed: %s\n", id.c_str());
        }
        return 0;
    }

    fprintf(stderr, "%s: 未知 workspace 子命令\n", PROGNAME);
    usage();
    return 2;
}

int wmain(int argc, wchar_t **argv) {
    // FG-N4.2c：零插件 CLI 快路径 —— Git core.fsmonitor 以 "<exe> <version> <token>" 直调
    if (argc == 3 && (wcscmp(argv[1], L"2") == 0 || wcscmp(argv[1], L"1") == 0)) {
        return gitfs::fastgit_fsmonitor_hook_main(argc, argv);
    }
    if (argc >= 3 && wcscmp(argv[1], L"gitfs") == 0 && wcscmp(argv[2], L"_fsmonitor") == 0) {
        return gitfs::fastgit_fsmonitor_hook_main(argc - 2, argv + 2);
    }
    plyfs::config::load_and_apply_runtime_config(false);
    if (argc >= 2 && wcscmp(argv[1], L"doctor") == 0) {
        return run_doctor_command(argc - 2, argv + 2);
    }
    if (argc >= 2 && wcscmp(argv[1], L"cleanup-shadow") == 0) {
        return run_cleanup_shadow_command(argc - 2, argv + 2);
    }
    if (argc >= 2 && wcscmp(argv[1], L"inspect") == 0) {
        return run_inspect_command(argc - 2, argv + 2);
    }
    if (argc >= 2 && wcscmp(argv[1], L"export-diff") == 0) {
        return run_export_diff_command(argc - 2, argv + 2);
    }
    if (argc >= 2 && wcscmp(argv[1], L"apply-diff") == 0) {
        return run_apply_diff_command(argc - 2, argv + 2);
    }
    if (argc >= 2 && wcscmp(argv[1], L"repack") == 0) {
        return run_repack_command(argc - 2, argv + 2);
    }
    if (argc >= 2 && wcscmp(argv[1], L"workspace") == 0) {
        return run_workspace_command(argc - 2, argv + 2);
    }
    if (argc >= 2 && wcscmp(argv[1], L"run") == 0) {
        return run_manager_command(argc - 2, argv + 2);
    }
    // gitfs 子命令分发（fastgit 生命周期 + 端到端，M1-M4；解析见 cmd.cpp）
    if (argc >= 2 && argv[1][0] != L'-') {
        if (wcscmp(argv[1], L"gitfs") == 0) {
            load_plugins_for_gitfs();
            return gitfs::run_gitfs_cmd(argc - 2, argv + 2);
        }
        usage();
        return 1;
    }

    PWSTR upper_dir = nullptr;
    PWSTR mount_point = nullptr;
    std::vector<std::wstring> lower_dirs;   // 多 lower（从底到顶）
    FrontendType frontend_type = FrontendType::Auto;
    std::string custom_frontend_name;
    bool explicit_frontend = false;
    std::string upper_backend_name;

    for (int i = 1; i < argc; i++) {
        if (wcscmp(argv[i], L"--backend") == 0) {
            if (++i >= argc) { usage(); return 1; }
            for (const wchar_t *p = argv[i]; *p; ++p) {
                if (*p < 0x20 || *p > 0x7e) {
                    fprintf(stderr, "%s: invalid --backend name\n", PROGNAME);
                    return 1;
                }
                upper_backend_name.push_back(static_cast<char>(*p));
            }
            continue;
        }
        if (argv[i][0] != L'-') { usage(); return 1; }
        switch (argv[i][1]) {
        case L'?': usage(); return 1;
        case L'u': if (++i >= argc) { usage(); return 1; } upper_dir = argv[i]; break;
        case L'l': if (++i >= argc) { usage(); return 1; } lower_dirs.push_back(argv[i]); break;
        case L'm': if (++i >= argc) { usage(); return 1; } mount_point = argv[i]; break;
        case L'f': {
            if (++i >= argc) { usage(); return 1; }
            std::wstring t = argv[i];
            if (t == L"auto") frontend_type = FrontendType::Auto;
            else if (t == L"winfsp") frontend_type = FrontendType::WinFsp;
            else if (t == L"projfs") frontend_type = FrontendType::ProjFs;
            else if (t == L"dokan") frontend_type = FrontendType::Dokan;
            else {
                // 允许通过声明式插件清单按名称加载第三方前端插件（<name>-frontend.dll）
                std::string candidate;
                bool safe_name = !t.empty() && t.size() <= 32;
                for (wchar_t ch : t) {
                    if (ch >= L'A' && ch <= L'Z') ch = static_cast<wchar_t>(ch - L'A' + L'a');
                    if (!((ch >= L'a' && ch <= L'z') || (ch >= L'0' && ch <= L'9') ||
                          ch == L'-' || ch == L'_')) {
                        safe_name = false;
                        break;
                    }
                    candidate.push_back(static_cast<char>(ch));
                }
                if (!safe_name) { usage(); return 1; }
                custom_frontend_name = std::move(candidate);
            }
            explicit_frontend = true;
            break;
        }
        default:  usage(); return 1;
        }
    }

    if (!explicit_frontend) {
        const std::string ext_fe = fastfs::worker::resolve_configured_external_frontend_name();
        if (!ext_fe.empty()) {
            custom_frontend_name = ext_fe;
            frontend_type = FrontendType::Auto;
        } else {
            const uint32_t cfg_fe = fastfs::worker::resolve_configured_default_frontend_id(true);
            if (cfg_fe == FASTFS_FRONTEND_DOKAN) frontend_type = FrontendType::Dokan;
            else if (cfg_fe == FASTFS_FRONTEND_PROJFS) frontend_type = FrontendType::ProjFs;
            else if (cfg_fe == FASTFS_FRONTEND_WINFSP) frontend_type = FrontendType::WinFsp;
            else frontend_type = FrontendType::Auto;
        }
    }

    bool auto_readonly_no_upper = false;
    if (!upper_dir && mount_point && !lower_dirs.empty() &&
        (!custom_frontend_name.empty() ||
         frontend_type == FrontendType::Auto ||
         frontend_type == FrontendType::ProjFs ||
         frontend_type == FrontendType::Dokan ||
         frontend_type == FrontendType::WinFsp) &&
        upper_backend_name.empty()) {
        // 未指定 -u 时：Auto/Dokan/WinFsp 与外部命名前端走零写入只读挂载（不传 upper，避免递归/写盘）；
        // 显式 ProjFS 保持在挂载目录承载实体写入的兼容行为。
        if (custom_frontend_name.empty() && frontend_type == FrontendType::ProjFs) {
            upper_dir = mount_point;
        } else {
            auto_readonly_no_upper = true;
        }
    }
    if ((!upper_dir && !auto_readonly_no_upper) || !mount_point) {
        usage();
        return 1;
    }

    // 先完成命令/frontend/lower 解析，再按固定名称加载必要插件；
    // Auto 优先 Dokan（仅当宿主 dokan2 驱动就绪时加载，避免缺 DLL 阻断回退），
    // 再回退 ProjFS / WinFsp。MIT-only 编译由 allowlist 自动排除非 MIT 插件。
    std::vector<std::wstring> plugins;
    if (!custom_frontend_name.empty()) {
        std::wstring custom_dll(custom_frontend_name.begin(), custom_frontend_name.end());
        custom_dll += L"-frontend.dll";
        append_plugin(&plugins, custom_dll.c_str());
    } else switch (frontend_type) {
    case FrontendType::Auto:
#if !defined(UNIONFS_PACKAGE_MIT_ONLY)
        if (fastfs::security::probe_dokany_runtime().ready()) {
            append_plugin(&plugins, L"dokany-frontend.dll");
        }
#endif
        append_plugin(&plugins, L"projfs-frontend.dll");
#if !defined(UNIONFS_PACKAGE_MIT_ONLY)
        append_plugin(&plugins, L"winfsp-frontend.dll");
#endif
        break;
    case FrontendType::WinFsp:
        append_plugin(&plugins, L"winfsp-frontend.dll");
        break;
    case FrontendType::ProjFs:
        append_plugin(&plugins, L"projfs-frontend.dll");
        break;
    case FrontendType::Dokan:
        append_plugin(&plugins, L"dokany-frontend.dll");
        break;
    }
    std::string probe_error;
    if (!append_lower_plugins(lower_dirs, &plugins, &probe_error)) {
        fprintf(stderr, "%s: lower source probe failed: %s\n",
                PROGNAME, probe_error.c_str());
        return 1;
    }
    if (!upper_backend_name.empty() && upper_backend_name != "ntfs") {
        std::wstring plugin_dll;
        plugin_dll.assign(upper_backend_name.begin(), upper_backend_name.end());
        plugin_dll += L"-backend.dll";
        append_plugin(&plugins, plugin_dll.c_str());
    }
    load_plugins(plugins);

    fprintf(stdout, "%s: mounting upper=%ls lower[%zu]=%ls mount=%ls frontend=%s\n",
            PROGNAME, upper_dir ? upper_dir : L"(readonly)",
            lower_dirs.size(),
            lower_dirs.empty() ? L"(none)" : lower_dirs.back().c_str(),
            mount_point,
            custom_frontend_name.empty() ? vfsbridge_type_name(frontend_type)
                                         : custom_frontend_name.c_str());

    // 构建配置（lower_paths 从底到顶；单层时兼容 lower_path）
    FrontendConfig cfg;
    if (upper_dir) {
        cfg.upper_path = upper_dir;
    }
    cfg.mount_point = mount_point;
    if (auto_readonly_no_upper) {
        cfg.mount_flags |= FASTFS_MOUNT_FLAG_READ_ONLY;
    }
    cfg.upper_backend_name = upper_backend_name;
    cfg.single_layer_writable =
        lower_dirs.empty() && !upper_backend_name.empty() && upper_backend_name != "ntfs";
    if (lower_dirs.size() == 1) {
        cfg.lower_path = lower_dirs[0];
    } else if (!lower_dirs.empty()) {
        cfg.lower_paths = lower_dirs;
        cfg.lower_path = lower_dirs.back();
    }

    // 创建 frontend
    std::string err;
    auto frontend = custom_frontend_name.empty()
                        ? create_vfsbridge(frontend_type, cfg, &err)
                        : create_vfsbridge_by_name(custom_frontend_name.c_str(), cfg, &err);
    if (!frontend) {
        fprintf(stderr, "%s: frontend creation failed: %s\n",
                PROGNAME, err.c_str());
        if (frontend_type == FrontendType::Auto || frontend_type == FrontendType::ProjFs) {
            const auto pf = fastfs::security::probe_projfs_environment();
            if (!pf.ready()) {
                fprintf(stderr, "%s\n", fastfs::security::format_projfs_remediation_hint(pf).c_str());
            }
        }
        return 1;
    }
    fprintf(stdout, "%s: using frontend: %s\n", PROGNAME, frontend->name());
    fflush(stdout);

    // 挂载 + 运行（阻塞直到停止；安装控制台信号处理确保 Ctrl+C 优雅卸载）
    if (frontend->mount() != 0) {
        fprintf(stderr, "%s: mount failed: %s\n",
                PROGNAME, frontend->last_error().c_str());
        if (frontend_type == FrontendType::Auto || frontend_type == FrontendType::ProjFs) {
            const auto pf = fastfs::security::probe_projfs_environment();
            if (!pf.ready()) {
                fprintf(stderr, "%s\n", fastfs::security::format_projfs_remediation_hint(pf).c_str());
            }
        }
        return 1;
    }
    static std::atomic<VfsFrontend *> g_active_cli_frontend{nullptr};
    g_active_cli_frontend.store(frontend.get());
    auto cli_ctrl_handler = [](DWORD ctrl_type) -> BOOL {
        if (ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT ||
            ctrl_type == CTRL_CLOSE_EVENT) {
            if (VfsFrontend *fe = g_active_cli_frontend.load())
                fe->stop();
            return TRUE;
        }
        return FALSE;
    };
    SetConsoleCtrlHandler(cli_ctrl_handler, TRUE);
    int rc = frontend->run();
    SetConsoleCtrlHandler(cli_ctrl_handler, FALSE);
    g_active_cli_frontend.store(nullptr);
    if (rc != 0 && !frontend->last_error().empty()) {
        fprintf(stderr, "%s: %s\n", PROGNAME, frontend->last_error().c_str());
    }
    frontend->unmount();
    return rc;
}

int main() {
    int argc;
    PWSTR *argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv) {
        fprintf(stderr, "CommandLineToArgvW failed\n");
        return 1;
    }
    int ret = wmain(argc, argv);
    LocalFree(argv);
    return ret;
}
