/**
 * @file cmd.cpp
 *
 * fastgit 子命令实现。参数先交给 cmd_parse 的纯 parser，确认 plan 后才进入
 * Git、文件系统和挂载执行路径。
 */

#include "cmd.h"
#include "checkout.h"
#include "clone.h"
#include "cmd_parse.h"
#include "../backends/git_object_store.h"
#include "../backends/git_shared_cache.h"
#include "host_runtime.h"
#include "lifecycle.h"
#include "merge.h"
#include "mount.h"
#include "supervised_lifecycle.h"
#include <stdio.h>
#include <string>
#include <vector>

#define PROGNAME "unionfs-win"

namespace gitfs {

static void usage() {
    fprintf(stderr,
        "usage: %s gitfs <command> <args...>\n"
        "\n"
        "gitfs 子命令（fastgit 生命周期 + 端到端，M1-M4）:\n"
        "  convert  <repo>            传统 git 仓库 → fastgit 布局（虚拟化开关；\n"
        "                             装 hooks + 写数据根 + skip-worktree 全设；\n"
        "                             原 enable 命令的改名——M4-0 消除歧义）\n"
        "  mount    <repo>            挂载虚拟视图（GitBackend + cow + .git 透传；\n"
        "                             阻塞运行，Ctrl+C 退出自动 unmount）\n"
        "  unmount  <repo>            停止挂载（清理残留，数据根保留，skip 位\n"
        "                             保留——下次 mount 直接生效；未挂载时幂等）\n"
        "  restore  <repo>            数据根布局 → 传统 git 仓库（物化 cow + 删\n"
        "                             数据根 + 重建工作树——原 stop 命令的改名）\n"
        "  status   <repo>            打印数据根状态（NormalRepo/Enabled/Mounted/\n"
        "                             Partial；等价 repair 的只读模式）\n"
        "  repair   <repo>            检测数据根状态 + 尝试修复异常（M1-M2 用）\n"
        "  config   <project> --data-dir <new-root>  已卸载 Z 同卷迁移数据根\n"
        "  checkout <repo> <target> [--force]   切分支（拦截：变化集水合检测\n"
        "                             + 删 placeholder + 真实 checkout + 重设 skip；\n"
        "                             支持 --supervised 监督协调代际迁移租约）\n"
        "  merge    <repo> <git merge args...>  merge 拦截（M4-2：迭代水合重试\n"
        "                             ——挂载态下 merge 对 skip 虚拟文件做真实 stat\n"
        "                             校验会拒写，报错清单水合后重试；成功后重设\n"
        "                             skip；冲突保留工作树由用户解决；--abort 透传）\n"
        "  clone    <url> [<dir>] [--full] 克隆 + fastgit 启用 + 自动挂载\n"
        "                             （默认 partial：blob 按需下载；--full 全量）\n"
        "  sandbox  create <sandbox> <base> [--ref <r>] [--branch <b>] [--data-dir <root>] [--supervised] [--supervisor-pipe <p>]\n"
        "  sandbox  fork   <new-sb> <src-sb> [--branch <b>] [--data-dir <root>] [--supervised] [--supervisor-pipe <p>]\n"
        "  sandbox  snapshot <sandbox> <name> [--data-dir <root>]\n"
        "  sandbox  reset  <sandbox> (--to <snap|ref> | --base) [--data-dir <root>]\n"
        "  sandbox  list   [<base-or-data-root>]\n"
        "  sandbox  destroy <sandbox> [--force] [--data-dir <root>]\n"
        "\n"
        "  --data-dir <root>：convert/clone 指定目标数据根；\n"
        "    mount/unmount/restore/status/repair 显式定位既有根（校验 state 映射）。\n"
        "  --supervised：强制经由监督门控执行（生产未初始化时 fail-closed 拒绝；可配 --supervisor-pipe）。\n"
        "  host-run <repo> --gate-epoch <n> --request-id <id> [--custody-spec-pipe <p>] [--ready-file <f>] [--no-barrier]\n"
        "    受控宿主运行入口（需先持门控绑定，绝不回退旧挂载）。\n"
        "  supervisor-run [--shutdown-event <name>] [--multi-slot] [--max-slots <2..64>]\n"
        "    独立监督者 G 守护入口（默认单槽；传 --multi-slot 启用多槽并发注册表，未部署时 fail-closed 拒绝）。\n"
        "  supervisor-slots [--supervisor-pipe <p>]\n"
        "    只读枚举监督者 G 当前登记的工作区槽位与阻塞/挂载状态。\n"
        "  supervisor-init --confirm-production-init\n"
        "    一次性生产部署初始化（固定 ProgramData\\FastGit，仅限管理员受限 DACL + 创世账本）。\n"
        "  supervisor-verify\n"
        "    只读核验生产部署根目录、重解析点、受限 DACL 与 SHA-256 账本完整性。\n"
        "  supervisor-reset --archive-blocked --confirm-production-reset\n"
        "    仅在 Blocked/Corrupt 且无存活 G 持锁时归档旧账本与诊断侧车，并重建创世 Idle 账本。\n"
        "  cache-run [--cache-dir <dir>] [--cache-pipe <p>] [--budget-mb <N>] [--shutdown-event <e>]\n"
        "    启动本机同用户 L2 共享对象缓存守护进程（fail-open，不缓存路径/tree/commit）。\n"
        "  cache-status [--cache-pipe <p>]\n"
        "    查询共享对象缓存服务状态、磁盘配额、文件计数与命中统计。\n"
        "  cache-stop [--cache-pipe <p>]\n"
        "    优雅停止共享对象缓存守护进程并持久化 usage.json。\n"
        "  支持边界：FastGit 受管期间不支持创建或使用 linked worktree；请使用独立传统仓库。\n"
        "    实体 linked worktree 不受虚拟视图管理；原生 git worktree 仍可能直通。\n",
        PROGNAME
    );
}

int run_gitfs_cmd(int argc, wchar_t **argv) {
    if (argc < 1) {
        usage();
        return 1;
    }
    std::vector<std::wstring> args(argv, argv + argc);
    GitfsCommandPlan plan;
    std::wstring parse_error;
    if (!parse_gitfs_command(args, &plan, &parse_error)) {
        if (!parse_error.empty())
            fprintf(stderr, "%s: %s\n", PROGNAME, wide_to_utf8(parse_error).c_str());
        usage();
        return 1;
    }
    const std::wstring &sub = plan.subcommand;
    const std::vector<std::wstring> &pos = plan.positional;
    std::string err;

    if (sub == L"host-run") {
        const int rc = run_controlled_host_cli(plan, &err);
        if (rc != 0) {
            fprintf(stderr, "%s: host-run 失败: %s\n", PROGNAME,
                    err.empty() ? "controlled host exited non-zero" : err.c_str());
            return 1;
        }
        return 0;
    }

    if (sub == L"supervisor-run") {
        const int rc = run_supervisor_cli(plan, &err);
        if (rc != 0) {
            fprintf(stderr, "%s: supervisor-run 失败: %s\n", PROGNAME,
                    err.empty() ? "supervisor unavailable" : err.c_str());
            return 1;
        }
        return 0;
    }

    if (sub == L"supervisor-init") {
        const int rc = run_supervisor_init_cli(plan, &err);
        if (rc != 0) {
            fprintf(stderr, "%s: supervisor-init 失败: %s\n", PROGNAME,
                    err.empty() ? "deployment init rejected" : err.c_str());
            return 1;
        }
        return 0;
    }

    if (sub == L"supervisor-verify") {
        const int rc = run_supervisor_verify_cli(plan, &err);
        if (rc != 0) {
            fprintf(stderr, "%s: supervisor-verify 失败: %s\n", PROGNAME,
                    err.empty() ? "deployment unhealthy" : err.c_str());
            return 1;
        }
        return 0;
    }

    if (sub == L"supervisor-reset") {
        const int rc = run_supervisor_reset_cli(plan, &err);
        if (rc != 0) {
            fprintf(stderr, "%s: supervisor-reset 失败: %s\n", PROGNAME,
                    err.empty() ? "deployment reset rejected" : err.c_str());
            return 1;
        }
        return 0;
    }

    if (sub == L"supervisor-slots") {
        const int rc = run_supervisor_slots_cli(plan, &err);
        if (rc != 0) {
            fprintf(stderr, "%s: supervisor-slots 失败: %s\n", PROGNAME,
                    err.empty() ? "supervisor unavailable" : err.c_str());
            return 1;
        }
        return 0;
    }

    if (sub == L"cache-run") {
        SharedObjectCacheConfig cfg;
        cfg.cache_dir = plan.cache_dir;
        cfg.pipe_name = plan.cache_pipe;
        if (plan.cache_budget_set) {
            cfg.has_explicit_budget = true;
            cfg.budget_bytes = plan.cache_budget_mb * 1024ull * 1024ull;
        }
        HANDLE sd_ev = nullptr;
        if (!plan.shutdown_event.empty()) {
            sd_ev = OpenEventW(SYNCHRONIZE, FALSE, plan.shutdown_event.c_str());
            if (!sd_ev) {
                fprintf(stderr, "%s: cache-run 无法打开 --shutdown-event (%lu)\n",
                        PROGNAME, GetLastError());
                return 1;
            }
            cfg.shutdown_event = sd_ev;
        }
        const int rc = SharedObjectCacheServer::run(cfg, &err);
        if (sd_ev) CloseHandle(sd_ev);
        if (rc != 0) {
            fprintf(stderr, "%s: cache-run 失败: %s\n", PROGNAME, err.c_str());
            return 1;
        }
        return 0;
    }

    if (sub == L"cache-status") {
        FgocClient cli(plan.cache_pipe);
        uint32_t ver = 0;
        if (!cli.ping(&ver)) {
            fprintf(stdout, "[fastgit-cache] running=0 pipe=%ls\n", cli.pipe_name().c_str());
            return 1;
        }
        FgocStatReply st{};
        if (!cli.stat("", &st)) {
            fprintf(stderr, "%s: cache-status 查询统计失败\n", PROGNAME);
            return 1;
        }
        fprintf(stdout,
                "[fastgit-cache] running=1 version=%u pipe=%ls total_bytes=%llu quota_bytes=%llu "
                "files=%u hits=%llu misses=%llu puts=%llu dedup=%llu corrupt=%llu lru_evict=%llu\n",
                ver, cli.pipe_name().c_str(),
                static_cast<unsigned long long>(st.total_bytes),
                static_cast<unsigned long long>(st.quota_bytes),
                st.file_count,
                static_cast<unsigned long long>(st.hits),
                static_cast<unsigned long long>(st.misses),
                static_cast<unsigned long long>(st.puts),
                static_cast<unsigned long long>(st.put_dedup),
                static_cast<unsigned long long>(st.corrupt_evictions),
                static_cast<unsigned long long>(st.lru_evictions));
        return 0;
    }

    if (sub == L"cache-stop") {
        FgocClient cli(plan.cache_pipe);
        if (!cli.shutdown_server()) {
            fprintf(stderr, "%s: cache-stop 失败：守护进程未运行或管道不可达 (%ls)\n",
                    PROGNAME, cli.pipe_name().c_str());
            return 1;
        }
        fprintf(stdout, "[fastgit-cache] stopped pipe=%ls\n", cli.pipe_name().c_str());
        return 0;
    }

    if (plan.supervised) {
        if (run_supervised_cli_command(plan, &err) != 0) {
            fprintf(stderr, "%s: %ls --supervised 失败: %s\n", PROGNAME, sub.c_str(),
                    err.empty() ? "gate rejected" : err.c_str());
            return 1;
        }
        return 0;
    }

    if (sub == L"config") {
        if (fastgit_relocate(pos[0], plan.data_dir, &err) != 0) {
            fprintf(stderr, "%s: config 失败: %s\n", PROGNAME, err.c_str());
            return 1;
        }
        fprintf(stdout, "%s: 数据根位置配置完成\n", PROGNAME);
        return 0;
    }

    if (sub == L"merge") {
        if (fastgit_merge(pos[0], plan.passthrough, &err) != 0) {
            fprintf(stderr, "%s: merge 失败: %s\n", PROGNAME, err.c_str());
            return 1;
        }
        fprintf(stdout, "%s: merge 完成\n", PROGNAME);
        return 0;
    }

    if (sub == L"mount") {
        fprintf(stdout, "%s: fastgit mount %ls（Ctrl+C 退出自动卸载）\n",
                PROGNAME, pos[0].c_str());
        // 阻塞直到停止（Ctrl+C 终止进程 → ProjFS 虚拟化由驱动自动清理，
        // fastgit_mount 的 run() 返回后执行 unmount + junction 清理）
        if (fastgit_mount(pos[0], &err, plan.data_dir) != 0) {
            fprintf(stderr, "%s: mount 失败: %s\n", PROGNAME, err.c_str());
            return 1;
        }
        fprintf(stdout, "%s: 已卸载\n", PROGNAME);
        return 0;
    }

    if (sub == L"convert" || sub == L"enable") {
        if (sub == L"enable") {
            fprintf(stderr, "[fastgit] 警告: 'enable' 已重命名为 'convert' "
                            "（M4-0 生命周期重命令）\n");
        }
        EnableResult res;
        if (fastgit_convert(pos[0], &res, &err, plan.data_dir) != 0) {
            fprintf(stderr, "%s: convert 失败: %s\n", PROGNAME, err.c_str());
            return 1;
        }
        fprintf(stdout, "%s: convert 完成——受管文件删除 %d、用户文件移 cow %d\n",
                PROGNAME, res.removed_files, res.cow_files);
        fprintf(stdout, "   挂载点: %ls\n   数据根: %ls\n",
                res.mount_point.c_str(), res.data_root.c_str());
        return 0;
    }

    if (sub == L"_reap-trash") {
        if (fastgit_reap_trash(pos[0], &err) != 0) {
            fprintf(stderr, "%s: _reap-trash 失败: %s\n", PROGNAME, err.c_str());
            return 1;
        }
        return 0;
    }

    if (sub == L"_fsmonitor") {
        wchar_t *fargv[3] = {
            const_cast<wchar_t *>(L"_fsmonitor"),
            const_cast<wchar_t *>(pos[0].c_str()),
            const_cast<wchar_t *>(pos[1].c_str()),
        };
        return fastgit_fsmonitor_hook_main(3, fargv);
    }

    if (sub == L"unmount") {
        if (fastgit_unmount(pos[0], &err, plan.data_dir) != 0) {
            fprintf(stderr, "%s: unmount 失败: %s\n", PROGNAME, err.c_str());
            return 1;
        }
        return 0;
    }

    if (sub == L"restore" || sub == L"stop") {
        if (sub == L"stop") {
            fprintf(stderr, "[fastgit] 警告: 'stop' 已重命名为 'restore' "
                            "（M4-0 生命周期重命令）；stop → unmount+restore 复合\n");
        }
        if (fastgit_restore(pos[0], &err, plan.data_dir) != 0) {
            fprintf(stderr, "%s: restore 失败: %s\n", PROGNAME, err.c_str());
            return 1;
        }
        fprintf(stdout, "%s: restore 完成——已恢复传统 git 仓库\n", PROGNAME);
        return 0;
    }

    if (sub == L"status") {
        if (fastgit_status(pos[0], &err, plan.data_dir) != 0) {
            fprintf(stderr, "%s: status 失败: %s\n", PROGNAME, err.c_str());
            return 1;
        }
        return 0;
    }

    if (sub == L"repair") {
        FastgitState st;
        if (fastgit_repair(pos[0], &st, &err, plan.data_dir) != 0) {
            fprintf(stderr, "%s: repair 失败: %s\n", PROGNAME, err.c_str());
            return 1;
        }
        const char *name = st == FastgitState::NormalRepo ? "NormalRepo"
                         : st == FastgitState::Mounted ? "Mounted"
                         : st == FastgitState::Enabled ? "Enabled"
                         : "Partial";
        fprintf(stdout, "%s: repair 状态: %s\n", PROGNAME, name);
        if (!err.empty())
            fprintf(stdout, "  %s\n", err.c_str());
        return 0;
    }

    if (sub == L"checkout") {
        if (fastgit_checkout(pos[0], pos[1], plan.force, &err, plan.data_dir) != 0) {
            fprintf(stderr, "%s: checkout 失败: %s\n", PROGNAME, err.c_str());
            return 1;
        }
        fprintf(stdout, "%s: checkout 完成: %ls → %ls%s\n",
                PROGNAME, pos[0].c_str(), pos[1].c_str(),
                plan.force ? " (--force)" : "");
        return 0;
    }

    if (sub == L"sandbox") {
        const std::wstring &act = plan.sandbox_action;
        if (act == L"create") {
            SandboxCreateOptions opts;
            opts.ref = plan.sandbox_ref;
            opts.branch = plan.sandbox_branch;
            opts.data_dir = plan.data_dir;
            SandboxInfo info;
            if (fastgit_sandbox_create(pos[0], pos[1], opts, &info, &err) != 0) {
                fprintf(stderr, "%s: sandbox create 失败: %s\n", PROGNAME, err.c_str());
                return 1;
            }
            fprintf(stdout,
                    "%s: sandbox create 完成\n  sandbox: %ls\n  data_root: %ls\n  commit: %s\n  branch: %s\n",
                    PROGNAME, info.sandbox_path.c_str(), info.data_root.c_str(),
                    info.base_commit.c_str(), info.branch.empty() ? "(detached)" : info.branch.c_str());
            return 0;
        }
        if (act == L"fork") {
            SandboxCreateOptions opts;
            opts.branch = plan.sandbox_branch;
            opts.data_dir = plan.data_dir;
            SandboxInfo info;
            if (fastgit_sandbox_fork(pos[0], pos[1], opts, &info, &err) != 0) {
                fprintf(stderr, "%s: sandbox fork 失败: %s\n", PROGNAME, err.c_str());
                return 1;
            }
            fprintf(stdout,
                    "%s: sandbox fork 完成\n  sandbox: %ls\n  data_root: %ls\n  head: %s\n  branch: %s\n",
                    PROGNAME, info.sandbox_path.c_str(), info.data_root.c_str(),
                    info.head_commit.c_str(), info.branch.empty() ? "(detached)" : info.branch.c_str());
            return 0;
        }
        if (act == L"snapshot") {
            if (fastgit_sandbox_snapshot(pos[0], pos[1], plan.data_dir, &err) != 0) {
                fprintf(stderr, "%s: sandbox snapshot 失败: %s\n", PROGNAME, err.c_str());
                return 1;
            }
            fprintf(stdout, "%s: sandbox snapshot 完成: %ls @ %ls\n",
                    PROGNAME, pos[0].c_str(), pos[1].c_str());
            return 0;
        }
        if (act == L"reset") {
            if (fastgit_sandbox_reset(pos[0], plan.reset_to, plan.reset_base, plan.data_dir, &err) != 0) {
                fprintf(stderr, "%s: sandbox reset 失败: %s\n", PROGNAME, err.c_str());
                return 1;
            }
            fprintf(stdout, "%s: sandbox reset 完成: %ls -> %ls\n",
                    PROGNAME, pos[0].c_str(),
                    plan.reset_base ? L"base" : plan.reset_to.c_str());
            return 0;
        }
        if (act == L"list") {
            const std::wstring query = !pos.empty() ? pos[0] : plan.data_dir;
            std::vector<SandboxInfo> items;
            if (fastgit_sandbox_list(query, &items, &err) != 0) {
                fprintf(stderr, "%s: sandbox list 失败: %s\n", PROGNAME, err.c_str());
                return 1;
            }
            for (const auto &it : items) {
                fprintf(stdout,
                        "[fastgit-sandbox] path=%ls data_root=%ls branch=%s head=%s base=%s mounted=%d snapshots=%zu\n",
                        it.sandbox_path.c_str(), it.data_root.c_str(),
                        it.branch.empty() ? "-" : it.branch.c_str(),
                        it.head_commit.empty() ? "-" : it.head_commit.c_str(),
                        it.base_commit.c_str(),
                        it.mounted ? 1 : 0,
                        it.snapshots.size());
            }
            fprintf(stdout, "[fastgit-sandbox-list] total=%zu\n", items.size());
            return 0;
        }
        if (act == L"destroy") {
            if (fastgit_sandbox_destroy(pos[0], plan.force, plan.data_dir, &err) != 0) {
                fprintf(stderr, "%s: sandbox destroy 失败: %s\n", PROGNAME, err.c_str());
                return 1;
            }
            fprintf(stdout, "%s: sandbox destroy 完成: %ls\n", PROGNAME, pos[0].c_str());
            return 0;
        }
    }

    if (sub == L"recycle") {
        fprintf(stderr, "%s: recycle 已移除（M4-3 实证：ProjFS 不支持实体→占位，"
                        "见 docs/FastGit.md §9.5）\n",
                PROGNAME);
        return 1;
    }

    if (sub == L"clone") {
        // 目录缺省：按 git clone 规则推断（url 尾段去 .git 后缀）
        std::wstring dir = pos.size() >= 2 ? pos[1] : clone_dir_from_url(pos[0]);
        if (fastgit_clone(pos[0], dir, plan.full, &err, plan.data_dir) != 0) {
            fprintf(stderr, "%s: clone 失败: %s\n", PROGNAME, err.c_str());
            return 1;
        }
        fprintf(stdout, "%s: clone + 虚拟化启用完成：%ls\n", PROGNAME,
                dir.c_str());
        // M4-1 弱网告知：partial 默认（--full 全量）
        if (!plan.full)
            fprintf(stdout,
                    "%s: 已启用 partial clone（blob 按需下载）——首次读取文件时\n"
                    "    可能联网取对象；离线时未缓存文件不可读（可用 --full 全量克隆）\n",
                    PROGNAME);
        // 自动挂载（阻塞运行，Ctrl+C 退出自动卸载）
        fprintf(stdout, "%s: 挂载 %ls（Ctrl+C 退出自动卸载）\n", PROGNAME,
                dir.c_str());
        if (fastgit_mount(dir, &err) != 0) {
            fprintf(stderr, "%s: mount 失败: %s\n", PROGNAME, err.c_str());
            return 1;
        }
        fprintf(stdout, "%s: 已卸载\n", PROGNAME);
        return 0;
    }

    fprintf(stderr, "%s: 未知 gitfs 子命令: %ls\n", PROGNAME, sub.c_str());
    usage();
    return 1;
}

} // namespace gitfs
