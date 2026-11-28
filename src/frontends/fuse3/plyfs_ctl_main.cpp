/**
 * @file plyfs_ctl_main.cpp
 *
 * FA12 LNX-3：plyfs-ctl 控制面 CLI 客户端入口。
 */

#include "control/daemon_client.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>

namespace {

std::string default_runtime_dir() {
    if (const char *xdg = std::getenv("XDG_RUNTIME_DIR"); xdg && xdg[0] == '/') {
        return std::string(xdg) + "/plyfs";
    }
    return "/tmp/plyfs-runtime-" + std::to_string(::geteuid());
}

void print_usage(const char *prog) {
    std::fprintf(
        stderr,
        "Usage: %s [--runtime-dir <dir>] <ping|mount|list|unmount|shutdown> "
        "[args...]\n"
        "  mount --lower <dir> --mount <dir> [--symlink-policy "
        "reject-escape|raw] [--allow-cross-ns]\n"
        "  unmount (--id <mount_id> | --mount <dir>)\n",
        prog ? prog : "plyfs-ctl");
}

} // namespace

int main(int argc, char **argv) {
    std::string runtime_dir = default_runtime_dir();
    int idx = 1;
    if (idx + 1 < argc && std::strcmp(argv[idx], "--runtime-dir") == 0) {
        runtime_dir = argv[idx + 1];
        idx += 2;
    }
    if (idx >= argc) {
        print_usage(argv[0]);
        return 2;
    }

    const std::string cmd = argv[idx++];
    if (cmd == "-h" || cmd == "--help") {
        print_usage(argv[0]);
        return 0;
    }
    plyfs_fuse::control::DaemonClient client(runtime_dir);
    plyfs_fuse::control::ControlResponse resp;
    int err_no = 0;
    std::string io_err;
    bool sent = false;

    if (cmd == "ping") {
        sent = client.ping(&resp, &err_no, &io_err);
    } else if (cmd == "list") {
        sent = client.list(&resp, &err_no, &io_err);
    } else if (cmd == "shutdown") {
        sent = client.shutdown(&resp, &err_no, &io_err);
    } else if (cmd == "mount") {
        std::string lower;
        std::string mount;
        std::string symlink_policy = "reject-escape";
        bool allow_cross_ns = false;
        for (int i = idx; i < argc; ++i) {
            if (std::strcmp(argv[i], "--lower") == 0 && i + 1 < argc) {
                lower = argv[++i];
            } else if (std::strcmp(argv[i], "--mount") == 0 && i + 1 < argc) {
                mount = argv[++i];
            } else if (std::strcmp(argv[i], "--symlink-policy") == 0 &&
                       i + 1 < argc) {
                symlink_policy = argv[++i];
            } else if (std::strcmp(argv[i], "--allow-cross-ns") == 0) {
                allow_cross_ns = true;
            } else {
                print_usage(argv[0]);
                return 2;
            }
        }
        if (lower.empty() || mount.empty()) {
            print_usage(argv[0]);
            return 2;
        }
        sent = client.mount(lower, mount, symlink_policy, allow_cross_ns,
                            &resp, &err_no, &io_err);
    } else if (cmd == "unmount") {
        std::string id;
        std::string mount;
        for (int i = idx; i < argc; ++i) {
            if (std::strcmp(argv[i], "--id") == 0 && i + 1 < argc) {
                id = argv[++i];
            } else if (std::strcmp(argv[i], "--mount") == 0 && i + 1 < argc) {
                mount = argv[++i];
            } else {
                print_usage(argv[0]);
                return 2;
            }
        }
        if (!id.empty()) {
            sent = client.unmount_by_id(id, &resp, &err_no, &io_err);
        } else if (!mount.empty()) {
            sent = client.unmount_by_path(mount, &resp, &err_no, &io_err);
        } else {
            print_usage(argv[0]);
            return 2;
        }
    } else {
        print_usage(argv[0]);
        return 2;
    }

    if (!sent) {
        std::fprintf(stderr, "IPC error (%d): %s\n", err_no, io_err.c_str());
        return 1;
    }

    if (!resp.ok) {
        std::fprintf(stderr, "Daemon error [%s/%d]: %s\n",
                     resp.error_code.c_str(), resp.error_errno,
                     resp.message.c_str());
        return 1;
    }

    for (const auto &kv : resp.fields) {
        std::printf("%s=%s\n", kv.first.c_str(), kv.second.c_str());
    }
    for (const auto &m : resp.mounts) {
        std::printf("%s pid=%d policy=%s adopted=%d lower=%s mount=%s\n",
                    m.mount_id.c_str(), static_cast<int>(m.worker_pid),
                    m.symlink_policy.c_str(), m.adopted ? 1 : 0,
                    m.lower_path.c_str(), m.mount_path.c_str());
    }
    return 0;
}
