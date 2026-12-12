#pragma once

/**
 * @file nfs3_loopback_server.h
 * @brief Pure-MIT self-contained loopback-only (127.0.0.1) ONC RPC v2 +
 *        MOUNT v3 + NFS v3 (RFC 1813) server over `plyfs::PosixFsOps`.
 *
 * Primary consumer: macOS kext-less mounting via native `/sbin/mount_nfs`
 * (`-o nolocks,vers=3,tcp,port=<P>,mountport=<P>`) requiring zero macFUSE
 * kexts and zero SIP changes. The TCP/XDR server itself is 100% portable
 * across macOS, Linux, and Windows for cross-platform protocol verification.
 */

#include "vfsbridge/posix_backend_adapter.h"

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace plyfs_nfs3 {

struct Nfs3ServerOptions {
    bool read_only = true;
    uint32_t uid = 0;
    uint32_t gid = 0;
    uint32_t max_io_bytes = 65536u;
};

class Nfs3LoopbackServer {
public:
    Nfs3LoopbackServer(std::unique_ptr<plyfs::PosixFsOps> fs,
                       Nfs3ServerOptions opts = {});
    ~Nfs3LoopbackServer();

    Nfs3LoopbackServer(const Nfs3LoopbackServer &) = delete;
    Nfs3LoopbackServer &operator=(const Nfs3LoopbackServer &) = delete;

    /// Bind strictly to 127.0.0.1:0 and start serving ONC RPC MOUNTv3 + NFSv3.
    bool start();

    /// Gracefully stop listening, close active client connections, and join threads.
    void stop();

    bool is_running() const noexcept { return running_.load(std::memory_order_acquire); }
    uint16_t port() const noexcept { return port_; }
    std::string last_error() const;

private:
    void accept_loop();
    void handle_client(int64_t client_sock);
    bool dispatch_rpc_message(const std::vector<uint8_t> &req, std::vector<uint8_t> *reply);
    void handle_mount_v3(uint32_t proc, const uint8_t *in, size_t in_len, std::vector<uint8_t> *body);
    void handle_nfs_v3(uint32_t proc, const uint8_t *in, size_t in_len, std::vector<uint8_t> *body);

    uint64_t intern_handle_locked(const std::string &rel_path);
    bool resolve_handle(const std::vector<uint8_t> &fh, std::string *rel_out);
    std::vector<uint8_t> encode_handle(uint64_t id) const;
    void rename_handles_prefix(const std::string &from_rel, const std::string &to_rel);
    void erase_handle_path(const std::string &rel);

    std::unique_ptr<plyfs::PosixFsOps> fs_;
    Nfs3ServerOptions opts_;
    uint64_t write_verf_ = 0x504C594653303335ULL;

    int64_t listen_sock_ = -1;
    uint16_t port_ = 0;
    std::atomic<bool> stop_requested_{false};
    std::atomic<bool> running_{false};
    std::thread accept_thread_;

    mutable std::mutex clients_mu_;
    std::vector<int64_t> active_clients_;
    std::vector<std::thread> client_threads_;

    mutable std::mutex fh_mu_;
    uint64_t next_fh_id_ = 2u; // 1 is always root "/"
    std::unordered_map<uint64_t, std::string> id_to_path_;
    std::unordered_map<std::string, uint64_t> path_to_id_;

    mutable std::mutex err_mu_;
    std::string last_error_;
};

struct Nfs3MountOptions {
    std::string mount_point;
    bool read_only = true;
    uint32_t uid = 0;
    uint32_t gid = 0;
    uint32_t ready_timeout_ms = 15000u;
    bool disable_attribute_cache = false;
};

/**
 * macOS kext-less mount controller wrapping `Nfs3LoopbackServer` + native
 * `/sbin/mount_nfs` / `/sbin/umount`.
 */
class Nfs3PosixMount {
public:
    Nfs3PosixMount(std::unique_ptr<plyfs::PosixFsOps> fs, Nfs3MountOptions opts);
    ~Nfs3PosixMount();

    Nfs3PosixMount(const Nfs3PosixMount &) = delete;
    Nfs3PosixMount &operator=(const Nfs3PosixMount &) = delete;

    /// Returns 0 on success, or positive POSIX errno on failure.
    int start();
    void stop();
    bool is_running() const noexcept;
    uint16_t port() const noexcept;
    std::string last_error() const;

private:
    Nfs3MountOptions opts_;
    std::unique_ptr<Nfs3LoopbackServer> server_;
    bool mounted_ = false;
    mutable std::mutex err_mu_;
    std::string last_error_;
};

} // namespace plyfs_nfs3
