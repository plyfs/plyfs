/**
 * @file plyfs_fuse_main.cpp
 *
 * FA12 LNX-2：最小 Linux FUSE3 只读挂载器入口（plyfs-fuse-ro）。
 *
 * 用法：
 *   plyfs-fuse-ro --lower <dir> --mount <dir> [--ready-file <path>]
 *                 [--allow-other] [--single-thread] [--debug]
 */

#include "fuse3_readonly_ops.h"
#include "readonly_lower.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

namespace {

void print_usage(const char *prog) {
    std::fprintf(
        stderr,
        "Usage: %s --lower <dir> --mount <dir> [--ready-file <path>] "
        "[--symlink-policy raw|reject-escape] [--cache-timeout <sec>] "
        "[--allow-other] [--single-thread] [--debug]\n",
        prog ? prog : "plyfs-fuse-ro");
}

} // namespace

int main(int argc, char **argv) {
    std::string lower_dir;
    std::string mount_dir;
    std::string ready_file;
    plyfs_fuse::SymlinkPolicy symlink_policy = plyfs_fuse::SymlinkPolicy::RejectEscape;
    double cache_timeout_sec = -1.0;
    bool allow_other = false;
    bool single_thread = false;
    bool debug = false;

    for (int i = 1; i < argc; ++i) {
        const char *arg = argv[i];
        if (std::strcmp(arg, "--lower") == 0 && i + 1 < argc) {
            lower_dir = argv[++i];
        } else if (std::strcmp(arg, "--mount") == 0 && i + 1 < argc) {
            mount_dir = argv[++i];
        } else if (std::strcmp(arg, "--ready-file") == 0 && i + 1 < argc) {
            ready_file = argv[++i];
        } else if (std::strcmp(arg, "--symlink-policy") == 0 && i + 1 < argc) {
            const char *val = argv[++i];
            if (std::strcmp(val, "raw") == 0) {
                symlink_policy = plyfs_fuse::SymlinkPolicy::Raw;
            } else if (std::strcmp(val, "reject-escape") == 0) {
                symlink_policy = plyfs_fuse::SymlinkPolicy::RejectEscape;
            } else {
                std::fprintf(stderr, "Invalid --symlink-policy: %s\n", val);
                return 2;
            }
        } else if (std::strcmp(arg, "--cache-timeout") == 0 && i + 1 < argc) {
            const char *val = argv[++i];
            char *end = nullptr;
            const double parsed = std::strtod(val, &end);
            if (!end || end == val || *end != '\0' || parsed < 0.0) {
                std::fprintf(stderr, "Invalid --cache-timeout: %s\n", val);
                return 2;
            }
            cache_timeout_sec = parsed;
        } else if (std::strcmp(arg, "--allow-other") == 0) {
            allow_other = true;
        } else if (std::strcmp(arg, "--single-thread") == 0) {
            single_thread = true;
        } else if (std::strcmp(arg, "--debug") == 0) {
            debug = true;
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

    if (lower_dir.empty() || mount_dir.empty()) {
        print_usage(argv[0]);
        return 2;
    }

    if (plyfs_abi_version() != PLYFS_ABI_VERSION_CURRENT) {
        std::fprintf(stderr, "plyfs ABI mismatch: 0x%08x\n",
                     plyfs_abi_version());
        return 1;
    }

    const plyfs_error_t reg_err =
        plyfs_fuse::register_plyfs_fuse_readonly_impl();
    if (reg_err != PLYFS_OK && reg_err != PLYFS_ERR_ALREADY_EXISTS) {
        std::fprintf(stderr, "plyfs_register_implementation failed: %s\n",
                     plyfs_error_name(reg_err));
        return 1;
    }

    plyfs_open_request_t req{};
    req.struct_size = sizeof(req);
    req.version = 1u;
    req.explicit_name = plyfs_fuse::kPlyfsFuseReadonlyImplName;
    req.required_capabilities = PLYFS_IMPL_CAP_READONLY;
    req.optional_capabilities = PLYFS_IMPL_CAP_SYMLINK;
    req.extensions = nullptr;

    plyfs_instance_t *plyfs_inst = nullptr;
    const plyfs_error_t open_err = plyfs_open_instance(&req, &plyfs_inst);
    if (open_err != PLYFS_OK || !plyfs_inst) {
        std::fprintf(stderr, "plyfs_open_instance failed: %s\n",
                     plyfs_error_name(open_err));
        plyfs_fuse::unregister_plyfs_fuse_readonly_impl();
        return 1;
    }

    uint64_t negotiated_caps = 0;
    const plyfs_error_t cap_err =
        plyfs_instance_negotiated_capabilities(plyfs_inst, &negotiated_caps);
    if (cap_err != PLYFS_OK ||
        (negotiated_caps & PLYFS_IMPL_CAP_READONLY) == 0) {
        std::fprintf(stderr, "plyfs capability negotiation failed: %s\n",
                     plyfs_error_name(cap_err));
        plyfs_instance_close(plyfs_inst);
        plyfs_instance_release(plyfs_inst);
        plyfs_fuse::unregister_plyfs_fuse_readonly_impl();
        return 1;
    }

    plyfs_fuse::ReadonlyLower lower;
    std::string lower_err;
    if (!lower.open_root(lower_dir, &lower_err)) {
        std::fprintf(stderr, "Failed to open lower directory '%s': %s\n",
                     lower_dir.c_str(), lower_err.c_str());
        plyfs_instance_close(plyfs_inst);
        plyfs_instance_release(plyfs_inst);
        plyfs_fuse::unregister_plyfs_fuse_readonly_impl();
        return 1;
    }
    lower.set_symlink_policy(symlink_policy);

    plyfs_fuse::FuseReadonlyContext ctx;
    ctx.lower = &lower;
    ctx.ready_file_path = ready_file;
    ctx.kernel_cache_timeout_sec = cache_timeout_sec;

    struct fuse_operations ops{};
    plyfs_fuse::fill_readonly_fuse_operations(&ops);

    struct fuse_args args = FUSE_ARGS_INIT(0, nullptr);
    fuse_opt_add_arg(&args, argv[0]);
    std::string opts_str = "ro,default_permissions,fsname=plyfs-fuse-ro";
    if (allow_other) {
        opts_str += ",allow_other";
    }
    fuse_opt_add_arg(&args, "-o");
    fuse_opt_add_arg(&args, opts_str.c_str());
    if (debug) {
        fuse_opt_add_arg(&args, "-d");
    }

    struct fuse *fuse = fuse_new(&args, &ops, sizeof(ops), &ctx);
    fuse_opt_free_args(&args);
    if (!fuse) {
        std::fprintf(stderr, "fuse_new failed\n");
        lower.close();
        plyfs_instance_close(plyfs_inst);
        plyfs_instance_release(plyfs_inst);
        plyfs_fuse::unregister_plyfs_fuse_readonly_impl();
        return 1;
    }

    if (fuse_mount(fuse, mount_dir.c_str()) != 0) {
        std::fprintf(stderr, "fuse_mount('%s') failed\n", mount_dir.c_str());
        fuse_destroy(fuse);
        lower.close();
        plyfs_instance_close(plyfs_inst);
        plyfs_instance_release(plyfs_inst);
        plyfs_fuse::unregister_plyfs_fuse_readonly_impl();
        return 1;
    }

    struct fuse_session *se = fuse_get_session(fuse);
    const bool sig_ok = (se != nullptr && fuse_set_signal_handlers(se) == 0);

    const int loop_rc = single_thread ? fuse_loop(fuse) : fuse_loop_mt(fuse, 0);

    if (sig_ok) {
        fuse_remove_signal_handlers(se);
    }
    fuse_unmount(fuse);
    fuse_destroy(fuse);
    lower.close();

    plyfs_instance_close(plyfs_inst);
    plyfs_instance_release(plyfs_inst);
    plyfs_fuse::unregister_plyfs_fuse_readonly_impl();

    if (loop_rc != 0) {
        std::fprintf(stderr, "fuse loop exited with %d\n", loop_rc);
        return 1;
    }
    return 0;
}
