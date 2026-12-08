#pragma once

/**
 * @file fuse3_posix_bridge.h
 * @brief Generic Linux `plyfs::PosixFsOps -> libfuse3` bridge (read-only & read-write).
 */

#ifndef FUSE_USE_VERSION
#  define FUSE_USE_VERSION 31
#endif

#include "vfsbridge/posix_backend_adapter.h"

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <fuse3/fuse.h>
#include <memory>
#include <mutex>
#include <string>
#include <sys/types.h>
#include <thread>
#include <unordered_map>

namespace plyfs_fuse {

struct Fuse3PosixMountOptions {
    std::string mount_point;
    std::string fs_name = "plyfs";
    bool read_only = false;
    bool allow_other = false;
    bool single_thread = false;
    bool install_signal_handlers = false;
    bool inherit_caller_owner = true;
    double kernel_cache_timeout_sec = 0.0;
    uint32_t ready_timeout_ms = 15000;
};

struct Fuse3PosixBridgeContext {
    struct OpenHandleEntry {
        void *fs_fh = nullptr;
        std::string rel_path;
    };

    plyfs::PosixFsOps *fs = nullptr;
    bool read_only = false;
    bool inherit_caller_owner = true;
    uid_t caller_uid = 0;
    gid_t caller_gid = 0;
    double kernel_cache_timeout_sec = 0.0;

    std::mutex ready_mu;
    std::condition_variable ready_cv;
    bool ready = false;
    bool exited = false;
    int loop_rc = 0;

    std::mutex handle_mu;
    uint64_t next_fh = 1;
    std::unordered_map<uint64_t, OpenHandleEntry> handles;
};

/// Populates a `struct fuse_operations` table that dispatches to `Fuse3PosixBridgeContext`
/// retrieved via `fuse_get_context()->private_data`.
void fill_posix_fuse_operations(struct fuse_operations *ops);

/// Non-blocking RAII/handle wrapper mounting any `plyfs::PosixFsOps` via libfuse3.
class Fuse3PosixMount final {
public:
    Fuse3PosixMount(std::unique_ptr<plyfs::PosixFsOps> fs,
                    Fuse3PosixMountOptions opts);
    ~Fuse3PosixMount();

    Fuse3PosixMount(const Fuse3PosixMount &) = delete;
    Fuse3PosixMount &operator=(const Fuse3PosixMount &) = delete;

    /// Mounts via libfuse3, starts the loop thread, and waits until FUSE init completes.
    /// Returns 0 on success or positive errno on failure.
    int start();

    /// Waits for FUSE `init` completion or early loop exit.
    int wait_ready(uint32_t timeout_ms);

    /// Idempotently stops the FUSE loop, unmounts the mount point, joins threads, and closes fs.
    void stop();

    bool is_running() const noexcept;
    const std::string &last_error() const noexcept { return last_error_; }
    const std::string &mount_point() const noexcept { return opts_.mount_point; }

private:
    std::unique_ptr<plyfs::PosixFsOps> fs_;
    Fuse3PosixMountOptions opts_;
    std::unique_ptr<Fuse3PosixBridgeContext> ctx_;
    struct fuse *fuse_ = nullptr;
    std::thread mount_thread_;
    bool created_mount_dir_ = false;
    std::atomic<bool> running_{false};
    std::string last_error_;
};

/// Convenience single-function blocking mount for CLI/tool entry points.
int mount_posix_fs_blocking(std::unique_ptr<plyfs::PosixFsOps> fs,
                            const Fuse3PosixMountOptions &opts,
                            std::string *err_out = nullptr);

} // namespace plyfs_fuse
