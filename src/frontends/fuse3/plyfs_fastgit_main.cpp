/**
 * @file plyfs_fastgit_main.cpp
 *
 * FA12 LNX-5 / LNX-6：Linux FastGit 生命周期 CLI：
 *   convert / mount / status / checkout / unmount / repair / restore
 *   + sandbox <create|fork|snapshot|reset|list|destroy>
 *   + cache-run / cache-status / cache-stop
 *   + 全局 --json 结构化输出与统一退出码（0=成功, 1=运行/状态失败, 2=用法/参数错误）
 */

#include "fastgit/fastgit_linux.h"
#include "git_fgoc_posix.h"

#include <atomic>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace {

std::atomic<bool> g_cache_stop_requested{false};

void on_signal_stop(int) {
    g_cache_stop_requested.store(true, std::memory_order_release);
}

void print_usage(const char *prog) {
    const char *p = prog ? prog : "plyfs-fastgit";
    std::fprintf(
        stderr,
        "Usage:\n"
        "  %s convert <repo> [--data-dir <dir>] [--json]\n"
        "  %s mount <repo> [--data-dir <dir>] [--overlay-bin <path>] [--symlink-policy reject-escape|raw] [--json]\n"
        "  %s status <repo> [--data-dir <dir>] [--json]\n"
        "  %s checkout <repo> <target> [--force|-f] [--data-dir <dir>] [--json]\n"
        "  %s unmount <repo> [--data-dir <dir>] [--json]\n"
        "  %s repair <repo> [--data-dir <dir>] [--json]\n"
        "  %s restore <repo> [--data-dir <dir>] [--json]\n"
        "  %s sandbox create <sandbox> <base> [--ref <r>] [--branch <b>] [--data-dir <dir>] [--mount] [--overlay-bin <p>] [--symlink-policy reject-escape|raw] [--json]\n"
        "  %s sandbox fork <new_sb> <src_sb> [--branch <b>] [--data-dir <dir>] [--src-data-dir <dir>] [--mount] [--overlay-bin <p>] [--symlink-policy reject-escape|raw] [--json]\n"
        "  %s sandbox snapshot <sandbox> <name> [--data-dir <dir>] [--json]\n"
        "  %s sandbox reset <sandbox> (--to <snap|ref> | --base) [--data-dir <dir>] [--json]\n"
        "  %s sandbox list <query_dir> [--json]\n"
        "  %s sandbox destroy <sandbox> [--force|-f] [--data-dir <dir>] [--json]\n"
        "  %s cache-run [--cache-dir <dir>] [--cache-sock <sock>] [--budget-mb <N>] [--json]\n"
        "  %s cache-status [--cache-sock <sock>] [--repo-key <rk>] [--json]\n"
        "  %s cache-stop [--cache-sock <sock>] [--json]\n",
        p, p, p, p, p, p, p, p, p, p, p, p, p, p, p, p);
}

std::string json_esc(const std::string &in) {
    std::string out;
    out.reserve(in.size() + 8);
    for (unsigned char c : in) {
        if (c == '\\') out += "\\\\";
        else if (c == '"') out += "\\\"";
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '\t') out += "\\t";
        else if (c >= 0x20) out.push_back(static_cast<char>(c));
    }
    return out;
}

int fail_cmd(bool json_mode,
             const std::string &cmd_name,
             int exit_code,
             const std::string &message) {
    if (json_mode) {
        std::printf(
            "{\"ok\":false,\"command\":\"%s\",\"exit_code\":%d,\"error\":\"%s\"}\n",
            json_esc(cmd_name).c_str(), exit_code, json_esc(message).c_str());
    } else {
        std::fprintf(stderr, "%s failed: %s\n", cmd_name.c_str(), message.c_str());
    }
    return exit_code;
}

bool parse_symlink_policy(const char *v, plyfs_fuse::SymlinkPolicy *out) {
    if (std::strcmp(v, "reject-escape") == 0) {
        *out = plyfs_fuse::SymlinkPolicy::RejectEscape;
        return true;
    }
    if (std::strcmp(v, "raw") == 0) {
        *out = plyfs_fuse::SymlinkPolicy::Raw;
        return true;
    }
    return false;
}

bool parse_u64_positive(const char *s, uint64_t *out) {
    if (!s || !s[0]) return false;
    char *endp = nullptr;
    const unsigned long long v = std::strtoull(s, &endp, 10);
    if (endp == s || *endp != '\0' || v == 0) return false;
    *out = static_cast<uint64_t>(v);
    return true;
}

std::string json_sandbox_info(const plyfs_fuse::fastgit::SandboxInfo &sb) {
    std::string s = "{";
    s += "\"sandbox_path\":\"" + json_esc(sb.sandbox_path) + "\"";
    s += ",\"data_root\":\"" + json_esc(sb.data_root) + "\"";
    s += ",\"base_repo\":\"" + json_esc(sb.base_repo) + "\"";
    s += ",\"base_commit\":\"" + json_esc(sb.base_commit) + "\"";
    s += ",\"head_commit\":\"" + json_esc(sb.head_commit) + "\"";
    s += ",\"branch\":\"" + json_esc(sb.branch) + "\"";
    s += ",\"mounted\":" + std::string(sb.mounted ? "true" : "false");
    s += ",\"snapshots\":[";
    for (std::size_t i = 0; i < sb.snapshots.size(); ++i) {
        if (i > 0) s += ",";
        s += "\"" + json_esc(sb.snapshots[i]) + "\"";
    }
    s += "]}";
    return s;
}

} // namespace

int main(int argc, char **argv) {
    using namespace plyfs_fuse::fastgit;
    using namespace plyfs_fuse::fgoc;

    bool json_mode = false;
    std::vector<std::string> args;
    args.reserve(static_cast<std::size_t>(argc));
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--json") == 0) {
            json_mode = true;
        } else {
            args.emplace_back(argv[i]);
        }
    }

    if (args.empty()) {
        print_usage(argv[0]);
        return fail_cmd(json_mode, "cli", 2, "missing subcommand");
    }

    const std::string &cmd = args[0];
    if (cmd == "-h" || cmd == "--help") {
        print_usage(argv[0]);
        return 0;
    }

    std::string err;

    // ------------------------------------------------------------------
    // cache-run / cache-status / cache-stop（无需 <repo>）
    // ------------------------------------------------------------------
    if (cmd == "cache-run") {
        std::string cache_dir;
        std::string cache_sock;
        uint64_t budget_mb = 256;
        for (std::size_t i = 1; i < args.size(); ++i) {
            if (args[i] == "--cache-dir" && i + 1 < args.size()) {
                cache_dir = args[++i];
            } else if (args[i] == "--cache-sock" && i + 1 < args.size()) {
                cache_sock = args[++i];
            } else if (args[i] == "--budget-mb" && i + 1 < args.size()) {
                if (!parse_u64_positive(args[++i].c_str(), &budget_mb)) {
                    return fail_cmd(json_mode, "cache-run", 2, "invalid --budget-mb value");
                }
            } else {
                return fail_cmd(json_mode, "cache-run", 2, "unknown or incomplete argument: " + args[i]);
            }
        }
        if (budget_mb > 1048576ull) budget_mb = 1048576ull;
        g_cache_stop_requested.store(false, std::memory_order_release);
        std::signal(SIGINT, on_signal_stop);
        std::signal(SIGTERM, on_signal_stop);
        const std::string eff_dir = cache_dir.empty() ? fgoc_default_cache_dir() : cache_dir;
        const std::string eff_sock = cache_sock.empty() ? fgoc_default_sock_path() : cache_sock;
        if (PosixSharedObjectCacheServer::run(eff_dir, eff_sock, budget_mb * 1024ull * 1024ull,
                                              &err, &g_cache_stop_requested) != 0) {
            return fail_cmd(json_mode, "cache-run", 1, err.empty() ? "cache server failed" : err);
        }
        if (json_mode) {
            std::printf("{\"ok\":true,\"command\":\"cache-run\",\"cache_dir\":\"%s\",\"cache_sock\":\"%s\"}\n",
                        json_esc(eff_dir).c_str(), json_esc(eff_sock).c_str());
        } else {
            std::printf("cache-run stopped\n");
        }
        return 0;
    }

    if (cmd == "cache-status") {
        std::string cache_sock;
        std::string repo_key;
        for (std::size_t i = 1; i < args.size(); ++i) {
            if (args[i] == "--cache-sock" && i + 1 < args.size()) {
                cache_sock = args[++i];
            } else if (args[i] == "--repo-key" && i + 1 < args.size()) {
                repo_key = args[++i];
            } else {
                return fail_cmd(json_mode, "cache-status", 2, "unknown or incomplete argument: " + args[i]);
            }
        }
        const std::string eff_sock = cache_sock.empty() ? fgoc_default_sock_path() : cache_sock;
        uint32_t ver = 0;
        FgocStatReply rep{};
        if (!fgoc_posix_ping(eff_sock, &ver) || !fgoc_posix_stat(eff_sock, repo_key, &rep)) {
            if (json_mode) {
                std::printf(
                    "{\"ok\":true,\"command\":\"cache-status\",\"running\":false,\"cache_sock\":\"%s\"}\n",
                    json_esc(eff_sock).c_str());
            } else {
                std::printf("[fastgit-cache] running=0 sock=%s\n", eff_sock.c_str());
            }
            return 1;
        }
        if (json_mode) {
            std::printf(
                "{\"ok\":true,\"command\":\"cache-status\",\"running\":true,\"version\":%u,"
                "\"cache_sock\":\"%s\",\"total_bytes\":%llu,\"quota_bytes\":%llu,"
                "\"files\":%u,\"hits\":%llu,\"misses\":%llu,\"puts\":%llu,"
                "\"dedup\":%llu,\"corrupt_evictions\":%llu,\"lru_evictions\":%llu}\n",
                ver, json_esc(eff_sock).c_str(),
                static_cast<unsigned long long>(rep.total_bytes),
                static_cast<unsigned long long>(rep.quota_bytes),
                rep.file_count,
                static_cast<unsigned long long>(rep.hits),
                static_cast<unsigned long long>(rep.misses),
                static_cast<unsigned long long>(rep.puts),
                static_cast<unsigned long long>(rep.put_dedup),
                static_cast<unsigned long long>(rep.corrupt_evictions),
                static_cast<unsigned long long>(rep.lru_evictions));
        } else {
            std::printf(
                "[fastgit-cache] running=1 version=%u sock=%s total_bytes=%llu quota_bytes=%llu "
                "files=%u hits=%llu misses=%llu puts=%llu dedup=%llu corrupt=%llu lru_evict=%llu\n",
                ver, eff_sock.c_str(),
                static_cast<unsigned long long>(rep.total_bytes),
                static_cast<unsigned long long>(rep.quota_bytes),
                rep.file_count,
                static_cast<unsigned long long>(rep.hits),
                static_cast<unsigned long long>(rep.misses),
                static_cast<unsigned long long>(rep.puts),
                static_cast<unsigned long long>(rep.put_dedup),
                static_cast<unsigned long long>(rep.corrupt_evictions),
                static_cast<unsigned long long>(rep.lru_evictions));
        }
        return 0;
    }

    if (cmd == "cache-stop") {
        std::string cache_sock;
        for (std::size_t i = 1; i < args.size(); ++i) {
            if (args[i] == "--cache-sock" && i + 1 < args.size()) {
                cache_sock = args[++i];
            } else {
                return fail_cmd(json_mode, "cache-stop", 2, "unknown or incomplete argument: " + args[i]);
            }
        }
        const std::string eff_sock = cache_sock.empty() ? fgoc_default_sock_path() : cache_sock;
        if (!fgoc_posix_shutdown(eff_sock)) {
            return fail_cmd(json_mode, "cache-stop", 1, "cache daemon unreachable at " + eff_sock);
        }
        if (json_mode) {
            std::printf("{\"ok\":true,\"command\":\"cache-stop\",\"cache_sock\":\"%s\"}\n",
                        json_esc(eff_sock).c_str());
        } else {
            std::printf("[fastgit-cache] stopped sock=%s\n", eff_sock.c_str());
        }
        return 0;
    }

    // ------------------------------------------------------------------
    // sandbox <create|fork|snapshot|reset|list|destroy>
    // ------------------------------------------------------------------
    if (cmd == "sandbox") {
        if (args.size() < 2) {
            print_usage(argv[0]);
            return fail_cmd(json_mode, "sandbox", 2, "sandbox requires action");
        }
        const std::string &act = args[1];
        const std::string full_cmd = "sandbox " + act;
        std::vector<std::string> pos;
        SandboxCreateOptions s_opts;
        std::string src_data_dir;
        std::string reset_to;
        bool reset_base = false;
        bool force = false;

        for (std::size_t i = 2; i < args.size(); ++i) {
            const std::string &a = args[i];
            if (!a.empty() && a[0] == '-') {
                if (a == "--ref" && i + 1 < args.size() && act == "create") {
                    s_opts.ref = args[++i];
                } else if (a == "--branch" && i + 1 < args.size() && (act == "create" || act == "fork")) {
                    s_opts.branch = args[++i];
                } else if (a == "--data-dir" && i + 1 < args.size() && act != "list") {
                    s_opts.data_dir = args[++i];
                } else if (a == "--src-data-dir" && i + 1 < args.size() && act == "fork") {
                    src_data_dir = args[++i];
                } else if (a == "--mount" && (act == "create" || act == "fork")) {
                    s_opts.mount_after_create = true;
                } else if (a == "--overlay-bin" && i + 1 < args.size() && (act == "create" || act == "fork")) {
                    s_opts.mount_options.overlay_bin = args[++i];
                } else if (a == "--symlink-policy" && i + 1 < args.size() && (act == "create" || act == "fork")) {
                    if (!parse_symlink_policy(args[++i].c_str(), &s_opts.mount_options.symlink_policy)) {
                        return fail_cmd(json_mode, full_cmd, 2, "invalid --symlink-policy");
                    }
                } else if (a == "--to" && i + 1 < args.size() && act == "reset") {
                    reset_to = args[++i];
                } else if (a == "--base" && act == "reset") {
                    reset_base = true;
                } else if ((a == "--force" || a == "-f") && act == "destroy") {
                    force = true;
                } else {
                    return fail_cmd(json_mode, full_cmd, 2, "unknown or invalid option: " + a);
                }
            } else {
                pos.push_back(a);
            }
        }

        if (act == "create") {
            if (pos.size() != 2) return fail_cmd(json_mode, full_cmd, 2, "expected <sandbox> <base>");
            SandboxInfo info;
            if (sandbox_create(pos[0], pos[1], s_opts, &info, &err) != 0) {
                return fail_cmd(json_mode, full_cmd, 1, err);
            }
            if (json_mode) {
                std::printf("{\"ok\":true,\"command\":\"sandbox create\",\"sandbox\":%s}\n",
                            json_sandbox_info(info).c_str());
            } else {
                std::printf("sandbox_path=%s\ndata_root=%s\nbase_commit=%s\nbranch=%s\nmounted=%d\n",
                            info.sandbox_path.c_str(), info.data_root.c_str(),
                            info.base_commit.c_str(), info.branch.c_str(), info.mounted ? 1 : 0);
            }
            return 0;
        }
        if (act == "fork") {
            if (pos.size() != 2) return fail_cmd(json_mode, full_cmd, 2, "expected <new_sb> <src_sb>");
            SandboxInfo info;
            if (sandbox_fork(pos[0], pos[1], s_opts, &info, &err, src_data_dir) != 0) {
                return fail_cmd(json_mode, full_cmd, 1, err);
            }
            if (json_mode) {
                std::printf("{\"ok\":true,\"command\":\"sandbox fork\",\"sandbox\":%s}\n",
                            json_sandbox_info(info).c_str());
            } else {
                std::printf("sandbox_path=%s\ndata_root=%s\nhead_commit=%s\nbranch=%s\nmounted=%d\n",
                            info.sandbox_path.c_str(), info.data_root.c_str(),
                            info.head_commit.c_str(), info.branch.c_str(), info.mounted ? 1 : 0);
            }
            return 0;
        }
        if (act == "snapshot") {
            if (pos.size() != 2) return fail_cmd(json_mode, full_cmd, 2, "expected <sandbox> <name>");
            if (sandbox_snapshot(pos[0], pos[1], s_opts.data_dir, &err) != 0) {
                return fail_cmd(json_mode, full_cmd, 1, err);
            }
            if (json_mode) {
                std::printf("{\"ok\":true,\"command\":\"sandbox snapshot\",\"sandbox_path\":\"%s\",\"snapshot\":\"%s\"}\n",
                            json_esc(pos[0]).c_str(), json_esc(pos[1]).c_str());
            } else {
                std::printf("snapshot=%s\nsandbox_path=%s\n", pos[1].c_str(), pos[0].c_str());
            }
            return 0;
        }
        if (act == "reset") {
            if (pos.size() != 1 || (reset_base == !reset_to.empty())) {
                return fail_cmd(json_mode, full_cmd, 2, "expected <sandbox> (--to <snap|ref> | --base)");
            }
            if (sandbox_reset(pos[0], reset_to, reset_base, s_opts.data_dir, &err) != 0) {
                return fail_cmd(json_mode, full_cmd, 1, err);
            }
            if (json_mode) {
                std::printf("{\"ok\":true,\"command\":\"sandbox reset\",\"sandbox_path\":\"%s\",\"target\":\"%s\"}\n",
                            json_esc(pos[0]).c_str(), json_esc(reset_base ? "base" : reset_to).c_str());
            } else {
                std::printf("reset=%s\nsandbox_path=%s\n",
                            reset_base ? "base" : reset_to.c_str(), pos[0].c_str());
            }
            return 0;
        }
        if (act == "list") {
            if (pos.size() != 1) return fail_cmd(json_mode, full_cmd, 2, "expected <query_dir>");
            std::vector<SandboxInfo> items;
            if (sandbox_list(pos[0], &items, &err) != 0) {
                return fail_cmd(json_mode, full_cmd, 1, err);
            }
            if (json_mode) {
                std::string arr = "[";
                for (std::size_t i = 0; i < items.size(); ++i) {
                    if (i > 0) arr += ",";
                    arr += json_sandbox_info(items[i]);
                }
                arr += "]";
                std::printf("{\"ok\":true,\"command\":\"sandbox list\",\"total\":%zu,\"sandboxes\":%s}\n",
                            items.size(), arr.c_str());
            } else {
                for (const auto &it : items) {
                    std::printf("[fastgit-sandbox] path=%s data_root=%s branch=%s head=%s base=%s mounted=%d snapshots=%zu\n",
                                it.sandbox_path.c_str(), it.data_root.c_str(),
                                it.branch.empty() ? "-" : it.branch.c_str(),
                                it.head_commit.empty() ? "-" : it.head_commit.c_str(),
                                it.base_commit.c_str(), it.mounted ? 1 : 0, it.snapshots.size());
                }
                std::printf("[fastgit-sandbox-list] total=%zu\n", items.size());
            }
            return 0;
        }
        if (act == "destroy") {
            if (pos.size() != 1) return fail_cmd(json_mode, full_cmd, 2, "expected <sandbox>");
            if (sandbox_destroy(pos[0], force, s_opts.data_dir, &err) != 0) {
                return fail_cmd(json_mode, full_cmd, 1, err);
            }
            if (json_mode) {
                std::printf("{\"ok\":true,\"command\":\"sandbox destroy\",\"sandbox_path\":\"%s\"}\n",
                            json_esc(pos[0]).c_str());
            } else {
                std::printf("destroyed=%s\n", pos[0].c_str());
            }
            return 0;
        }
        print_usage(argv[0]);
        return fail_cmd(json_mode, full_cmd, 2, "unknown sandbox action: " + act);
    }

    // ------------------------------------------------------------------
    // 原有 7 项生命周期子命令
    // ------------------------------------------------------------------
    const bool known_legacy =
        (cmd == "convert" || cmd == "mount" || cmd == "status" ||
         cmd == "checkout" || cmd == "unmount" || cmd == "repair" || cmd == "restore");
    if (!known_legacy) {
        print_usage(argv[0]);
        return fail_cmd(json_mode, cmd, 2, "unknown subcommand: " + cmd);
    }
    if (args.size() < 2) {
        print_usage(argv[0]);
        return fail_cmd(json_mode, cmd, 2, "missing <repo> argument");
    }

    if (cmd == "convert") {
        std::string data_dir;
        std::vector<std::string> pos;
        for (std::size_t i = 1; i < args.size(); ++i) {
            if (args[i] == "--data-dir" && i + 1 < args.size()) {
                data_dir = args[++i];
            } else if (!args[i].empty() && args[i][0] == '-') {
                return fail_cmd(json_mode, cmd, 2, "unknown argument: " + args[i]);
            } else {
                pos.push_back(args[i]);
            }
        }
        if (pos.size() != 1) return fail_cmd(json_mode, cmd, 2, "expected <repo>");
        ConvertSummary sum;
        if (convert_repo(pos[0], &sum, &err, data_dir) != 0) {
            return fail_cmd(json_mode, cmd, 1, err);
        }
        if (json_mode) {
            std::printf(
                "{\"ok\":true,\"command\":\"convert\",\"state\":\"Enabled\",\"repo\":\"%s\","
                "\"data_root\":\"%s\",\"removed_clean\":%d,\"moved_cow\":%d,\"whiteouts\":%d}\n",
                json_esc(sum.repo_path).c_str(), json_esc(sum.data_root).c_str(),
                sum.removed_clean_files, sum.moved_cow_files, sum.whiteout_files);
        } else {
            std::printf("state=Enabled\nrepo=%s\ndata_root=%s\nremoved_clean=%d\nmoved_cow=%d\nwhiteouts=%d\n",
                        sum.repo_path.c_str(), sum.data_root.c_str(),
                        sum.removed_clean_files, sum.moved_cow_files, sum.whiteout_files);
        }
        return 0;
    }

    if (cmd == "mount") {
        MountOptions opts;
        std::vector<std::string> pos;
        for (std::size_t i = 1; i < args.size(); ++i) {
            if (args[i] == "--overlay-bin" && i + 1 < args.size()) {
                opts.overlay_bin = args[++i];
            } else if (args[i] == "--data-dir" && i + 1 < args.size()) {
                opts.data_dir = args[++i];
            } else if (args[i] == "--symlink-policy" && i + 1 < args.size()) {
                if (!parse_symlink_policy(args[++i].c_str(), &opts.symlink_policy)) {
                    return fail_cmd(json_mode, cmd, 2, "invalid --symlink-policy");
                }
            } else if (!args[i].empty() && args[i][0] == '-') {
                return fail_cmd(json_mode, cmd, 2, "unknown argument: " + args[i]);
            } else {
                pos.push_back(args[i]);
            }
        }
        if (pos.size() != 1) return fail_cmd(json_mode, cmd, 2, "expected <repo>");
        if (mount_repo(pos[0], opts, &err) != 0) {
            return fail_cmd(json_mode, cmd, 1, err);
        }
        StatusInfo st;
        inspect_status(pos[0], &st, nullptr, opts.data_dir);
        if (json_mode) {
            std::printf(
                "{\"ok\":true,\"command\":\"mount\",\"state\":\"%s\",\"repo\":\"%s\","
                "\"data_root\":\"%s\",\"worker_pid\":%d,\"head_commit\":\"%s\"}\n",
                repo_state_name(st.state), json_esc(st.repo_path).c_str(),
                json_esc(st.data_root).c_str(), static_cast<int>(st.worker_pid),
                json_esc(st.head_commit).c_str());
        } else {
            std::printf("state=%s\nrepo=%s\nworker_pid=%d\nhead_commit=%s\n",
                        repo_state_name(st.state), st.repo_path.c_str(),
                        static_cast<int>(st.worker_pid), st.head_commit.c_str());
        }
        return 0;
    }

    if (cmd == "status") {
        std::string data_dir;
        std::vector<std::string> pos;
        for (std::size_t i = 1; i < args.size(); ++i) {
            if (args[i] == "--data-dir" && i + 1 < args.size()) {
                data_dir = args[++i];
            } else if (!args[i].empty() && args[i][0] == '-') {
                return fail_cmd(json_mode, cmd, 2, "unknown argument: " + args[i]);
            } else {
                pos.push_back(args[i]);
            }
        }
        if (pos.size() != 1) return fail_cmd(json_mode, cmd, 2, "expected <repo>");
        StatusInfo st;
        inspect_status(pos[0], &st, &err, data_dir);
        const bool is_partial = (st.state == FastgitRepoState::Partial);
        if (json_mode) {
            std::printf(
                "{\"ok\":%s,\"command\":\"status\",\"state\":\"%s\",\"repo\":\"%s\","
                "\"data_root\":\"%s\",\"worker_pid\":%d,\"head_commit\":\"%s\",\"detail\":\"%s\"}\n",
                is_partial ? "false" : "true",
                repo_state_name(st.state), json_esc(st.repo_path).c_str(),
                json_esc(st.data_root).c_str(), static_cast<int>(st.worker_pid),
                json_esc(st.head_commit).c_str(), json_esc(st.detail).c_str());
        } else {
            std::printf("state=%s\nrepo=%s\ndata_root=%s\nworker_pid=%d\nhead_commit=%s\ndetail=%s\n",
                        repo_state_name(st.state), st.repo_path.c_str(),
                        st.data_root.c_str(), static_cast<int>(st.worker_pid),
                        st.head_commit.c_str(), st.detail.c_str());
        }
        return is_partial ? 1 : 0;
    }

    if (cmd == "checkout") {
        std::string data_dir;
        bool force = false;
        std::vector<std::string> pos;
        for (std::size_t i = 1; i < args.size(); ++i) {
            if (args[i] == "--force" || args[i] == "-f") {
                force = true;
            } else if (args[i] == "--data-dir" && i + 1 < args.size()) {
                data_dir = args[++i];
            } else if (!args[i].empty() && args[i][0] == '-') {
                return fail_cmd(json_mode, cmd, 2, "unknown argument: " + args[i]);
            } else {
                pos.push_back(args[i]);
            }
        }
        if (pos.size() != 2) return fail_cmd(json_mode, cmd, 2, "expected <repo> <target>");
        int git_rc = 0;
        if (checkout_repo(pos[0], pos[1], force, &git_rc, &err, data_dir) != 0) {
            return fail_cmd(json_mode, cmd, git_rc != 0 ? git_rc : 1, err);
        }
        if (json_mode) {
            std::printf("{\"ok\":true,\"command\":\"checkout\",\"repo\":\"%s\",\"target\":\"%s\"}\n",
                        json_esc(pos[0]).c_str(), json_esc(pos[1]).c_str());
        }
        return 0;
    }

    if (cmd == "unmount") {
        std::string data_dir;
        std::vector<std::string> pos;
        for (std::size_t i = 1; i < args.size(); ++i) {
            if (args[i] == "--data-dir" && i + 1 < args.size()) {
                data_dir = args[++i];
            } else if (!args[i].empty() && args[i][0] == '-') {
                return fail_cmd(json_mode, cmd, 2, "unknown argument: " + args[i]);
            } else {
                pos.push_back(args[i]);
            }
        }
        if (pos.size() != 1) return fail_cmd(json_mode, cmd, 2, "expected <repo>");
        if (unmount_repo(pos[0], &err, data_dir) != 0) {
            return fail_cmd(json_mode, cmd, 1, err);
        }
        if (json_mode) {
            std::printf("{\"ok\":true,\"command\":\"unmount\",\"state\":\"Enabled\",\"repo\":\"%s\"}\n",
                        json_esc(pos[0]).c_str());
        } else {
            std::printf("state=Enabled\nrepo=%s\n", pos[0].c_str());
        }
        return 0;
    }

    if (cmd == "repair") {
        std::string data_dir;
        std::vector<std::string> pos;
        for (std::size_t i = 1; i < args.size(); ++i) {
            if (args[i] == "--data-dir" && i + 1 < args.size()) {
                data_dir = args[++i];
            } else if (!args[i].empty() && args[i][0] == '-') {
                return fail_cmd(json_mode, cmd, 2, "unknown argument: " + args[i]);
            } else {
                pos.push_back(args[i]);
            }
        }
        if (pos.size() != 1) return fail_cmd(json_mode, cmd, 2, "expected <repo>");
        StatusInfo st;
        if (repair_repo(pos[0], &st, &err, data_dir) != 0) {
            return fail_cmd(json_mode, cmd, 1,
                            std::string("state=") + repo_state_name(st.state) + ": " + err);
        }
        if (json_mode) {
            std::printf("{\"ok\":true,\"command\":\"repair\",\"state\":\"%s\",\"repo\":\"%s\"}\n",
                        repo_state_name(st.state), json_esc(st.repo_path).c_str());
        } else {
            std::printf("state=%s\nrepo=%s\n", repo_state_name(st.state), st.repo_path.c_str());
        }
        return 0;
    }

    if (cmd == "restore") {
        std::string data_dir;
        std::vector<std::string> pos;
        for (std::size_t i = 1; i < args.size(); ++i) {
            if (args[i] == "--data-dir" && i + 1 < args.size()) {
                data_dir = args[++i];
            } else if (!args[i].empty() && args[i][0] == '-') {
                return fail_cmd(json_mode, cmd, 2, "unknown argument: " + args[i]);
            } else {
                pos.push_back(args[i]);
            }
        }
        if (pos.size() != 1) return fail_cmd(json_mode, cmd, 2, "expected <repo>");
        if (restore_repo(pos[0], &err, data_dir) != 0) {
            return fail_cmd(json_mode, cmd, 1, err);
        }
        if (json_mode) {
            std::printf("{\"ok\":true,\"command\":\"restore\",\"state\":\"NormalRepo\",\"repo\":\"%s\"}\n",
                        json_esc(pos[0]).c_str());
        } else {
            std::printf("state=NormalRepo\nrepo=%s\n", pos[0].c_str());
        }
        return 0;
    }

    return fail_cmd(json_mode, cmd, 2, "unknown subcommand");
}
