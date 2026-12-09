/**
 * @file daemon_server.h
 *
 * FA12 LNX-3：Linux user daemon 控制面服务器（单实例锁、UDS + SO_PEERCRED、崩溃接管/清理）。
 */

#pragma once

#include "control_protocol.h"
#include "mount_state_store.h"
#include "uds_auth.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace plyfs_fuse::control {

struct DaemonConfig {
    std::string runtime_dir;
    std::string worker_binary_path;
    std::string ready_file_path;
    bool test_allow_relaxed_socket_mode = false;
};

class PlyfsDaemonServer {
public:
    explicit PlyfsDaemonServer(DaemonConfig config);
    ~PlyfsDaemonServer();

    PlyfsDaemonServer(const PlyfsDaemonServer &) = delete;
    PlyfsDaemonServer &operator=(const PlyfsDaemonServer &) = delete;

    /// 初始化运行目录、单实例锁、恢复 state.db、绑定 UDS 并写入 ready 文件。
    bool start(std::string *err_out = nullptr, int *errno_out = nullptr);

    /// 事件循环：处理客户端请求、信号停止及死 worker 自动清理。
    int run();

    /// 请求停止（可从信号处理或测试线程安全调用）。
    void request_stop();

    /// 请求平滑重启停止：释放控制面 socket，但保留活跃 FUSE worker 与 state.db
    /// 供新实例启动后自动接管（用于包升级 / systemd restart 零中断）。
    void request_detach_stop();

    /// 显式停止并清理所有托管挂载与运行文件。
    void stop_and_cleanup();

    const std::string &socket_path() const noexcept { return sock_path_; }
    std::size_t recovered_adopted_count() const noexcept {
        return recovered_adopted_count_;
    }
    std::size_t recovered_cleaned_count() const noexcept {
        return recovered_cleaned_count_;
    }

private:
    void recover_state_on_startup();
    void reap_and_cleanup_dead_workers();
    void handle_client(int client_fd);
    ControlResponse dispatch_request(const ControlRequest &req,
                                     const PeerIdentity &peer,
                                     bool *should_shutdown);
    ControlResponse handle_ping(const PeerIdentity &peer);
    ControlResponse handle_mount(const ControlRequest &req,
                                 const PeerIdentity &peer);
    ControlResponse handle_list();
    ControlResponse handle_unmount(const ControlRequest &req);
    ControlResponse handle_shutdown();
    bool wait_worker_exit(pid_t pid, uint64_t expected_starttime, int timeout_ms);
    void unmount_all_managed();
    void close_fds_and_unlink_runtime(bool unlink_state = true) noexcept;

    DaemonConfig config_;
    std::string lock_path_;
    std::string sock_path_;
    std::string state_path_;
    std::string ready_path_;
    std::string self_mnt_ns_;

    int lock_fd_ = -1;
    int listen_fd_ = -1;
    int wake_pipe_[2]{-1, -1};
    std::atomic<bool> stop_requested_{false};
    std::atomic<bool> detach_on_stop_{false};

    std::vector<ManagedMountRecord> mounts_;
    uint64_t next_mount_seq_ = 0;
    std::size_t recovered_adopted_count_ = 0;
    std::size_t recovered_cleaned_count_ = 0;
};

} // namespace plyfs_fuse::control
