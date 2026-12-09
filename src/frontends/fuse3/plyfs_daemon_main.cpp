/**
 * @file plyfs_daemon_main.cpp
 *
 * FA12 LNX-3：plyfs-daemon 用户态控制面守护进程入口。
 */

#include "control/daemon_server.h"

#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits.h>
#include <string>
#include <unistd.h>

namespace {

plyfs_fuse::control::PlyfsDaemonServer *g_server = nullptr;
volatile sig_atomic_t g_unmount_on_sigterm = 0;

void signal_handler(int sig) {
    if (!g_server) return;
    // On SIGTERM (package upgrade / `systemctl --user restart`), detach without
    // unmounting live FUSE3 workers so active mounts stay uninterrupted and are
    // adopted by the restarted daemon. Explicit `plyfs-ctl shutdown` or setting
    // PLYFS_DAEMON_UNMOUNT_ON_SIGTERM=1 still unmounts all managed mounts.
    if (sig == SIGTERM && !g_unmount_on_sigterm) {
        g_server->request_detach_stop();
        return;
    }
    g_server->request_stop();
}

std::string default_worker_alongside_self() {
    char exe[PATH_MAX]{};
    const ssize_t n = ::readlink("/proc/self/exe", exe, sizeof(exe) - 1);
    if (n <= 0) return {};
    exe[n] = '\0';
    std::string dir(exe);
    const std::size_t slash = dir.rfind('/');
    if (slash == std::string::npos) return {};
    return dir.substr(0, slash + 1) + "plyfs-fuse-ro";
}

std::string default_runtime_dir() {
    if (const char *xdg = std::getenv("XDG_RUNTIME_DIR"); xdg && xdg[0] == '/') {
        return std::string(xdg) + "/plyfs";
    }
    return "/tmp/plyfs-runtime-" + std::to_string(::geteuid());
}

void print_usage(const char *prog) {
    std::fprintf(
        stderr,
        "Usage: %s [--runtime-dir <dir>] [--worker <path>] "
        "[--ready-file <path>]\n",
        prog ? prog : "plyfs-daemon");
}

} // namespace

int main(int argc, char **argv) {
    plyfs_fuse::control::DaemonConfig cfg;
    cfg.runtime_dir = default_runtime_dir();
    cfg.worker_binary_path = default_worker_alongside_self();

    for (int i = 1; i < argc; ++i) {
        const char *arg = argv[i];
        if (std::strcmp(arg, "--runtime-dir") == 0 && i + 1 < argc) {
            cfg.runtime_dir = argv[++i];
        } else if (std::strcmp(arg, "--worker") == 0 && i + 1 < argc) {
            cfg.worker_binary_path = argv[++i];
        } else if (std::strcmp(arg, "--ready-file") == 0 && i + 1 < argc) {
            cfg.ready_file_path = argv[++i];
        } else if (std::strcmp(arg, "-h") == 0 ||
                   std::strcmp(arg, "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        } else {
            std::fprintf(stderr, "Unknown or incomplete argument: %s\n", arg);
            print_usage(argv[0]);
            return 2;
        }
    }

    plyfs_fuse::control::PlyfsDaemonServer server(cfg);
    std::string err;
    int err_no = 0;
    if (!server.start(&err, &err_no)) {
        std::fprintf(stderr, "plyfs-daemon start failed (%d): %s\n", err_no,
                     err.c_str());
        return 1;
    }

    g_server = &server;
    if (const char *flag = std::getenv("PLYFS_DAEMON_UNMOUNT_ON_SIGTERM");
        flag && (std::strcmp(flag, "1") == 0 || std::strcmp(flag, "true") == 0)) {
        g_unmount_on_sigterm = 1;
    }
    struct sigaction sa{};
    sa.sa_handler = signal_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    ::sigaction(SIGINT, &sa, nullptr);
    ::sigaction(SIGTERM, &sa, nullptr);

    const int rc = server.run();
    g_server = nullptr;
    return rc;
}
