#pragma once

/**
 * @file fuse_wire_posix_fs.h
 * @brief Userspace Linux `/dev/fuse` Wire-Protocol Initiator ("Mini Linux VFS")
 *        implementing `plyfs::PosixFsOps`.
 *
 * Bridges any daemon speaking standard Linux FUSE 7.x binary frames over TCP
 * (`fusewire://127.0.0.1:<port>[?token=...&timeout_ms=...]`) into PlyFS so it
 * can be read driverlessly (`plyfs.open`) or mounted natively on:
 *   - Windows (WinFsp / Dokany 2 / ProjFS, with optional COW & metadata cache)
 *   - Linux (FUSE3, with optional COW & metadata cache)
 *   - macOS (kext-less loopback NFSv3)
 */

#include "fuse_wire_protocol.h"
#include "vfsbridge/posix_backend_adapter.h"

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace plyfs_fuse_wire {

struct FuseWireOptions {
    std::string host = "127.0.0.1";
    uint16_t port = 0;
    /// Optional shared secret token (if non-empty, sends "PLYFS-FUSE-WIRE-AUTH <token>\n" before FUSE_INIT).
    /// When empty, byte 0 on the wire is the raw Linux `FUSE_INIT` `FuseInHeader` (zero wrapper overhead).
    std::string auth_token;
    bool read_only = false;
    uint32_t uid = 0;
    uint32_t gid = 0;
    uint32_t pid = 1;
    uint32_t connect_timeout_ms = 5000u;
    uint32_t io_timeout_ms = 15000u;
    uint32_t max_readahead = 131072u;
    uint32_t max_write = 131072u;
    /// Prefer FUSE_READDIRPLUS when negotiated; auto-falls back to FUSE_READDIR on -ENOSYS.
    bool prefer_readdirplus = true;
};

struct FuseWireStats {
    uint64_t requests_sent = 0;
    uint64_t responses_received = 0;
    uint64_t notifications_received = 0;
    uint64_t lookups = 0;
    uint64_t forgets_sent = 0;
    uint64_t bytes_read = 0;
    uint64_t bytes_written = 0;
    bool negotiated_readdirplus = false;
    uint32_t peer_major = 0;
    uint32_t peer_minor = 0;
    uint32_t peer_max_write = 0;
};

/// Returns true if `uri_utf8` begins with `fusewire://` (ASCII case-insensitive).
bool is_fuse_wire_uri(const std::string &uri_utf8) noexcept;

/// Parses `fusewire://host:port[?token=...&timeout_ms=...&ro=1]` into `FuseWireOptions`.
bool parse_fuse_wire_uri(const std::string &uri_utf8,
                         FuseWireOptions *opts_out,
                         std::string *error_out = nullptr);

/**
 * Userspace Linux `/dev/fuse` 7.x protocol client exposing `plyfs::PosixFsOps`.
 */
class FuseWirePosixFs final : public plyfs::PosixFsOps {
public:
    explicit FuseWirePosixFs(FuseWireOptions opts);
    ~FuseWirePosixFs() override;

    FuseWirePosixFs(const FuseWirePosixFs &) = delete;
    FuseWirePosixFs &operator=(const FuseWirePosixFs &) = delete;

    /// Connects to the FUSE wire daemon, starts the async demux thread, and runs `FUSE_INIT`.
    bool connect(std::string *error_out = nullptr);

    /// Sends `FUSE_BATCH_FORGET`/`FUSE_FORGET` for all live nodes + `FUSE_DESTROY`, then closes transport.
    void disconnect();

    bool is_connected() const noexcept { return connected_.load(std::memory_order_acquire); }
    std::string last_error() const;
    FuseWireStats stats() const;

    // -----------------------------------------------------------------------
    // plyfs::PosixFsOps implementation
    // -----------------------------------------------------------------------
    int stat(const char *path, plyfs::PosixStat *out) override;
    int open(const char *path, bool writeable, void **fh_out) override;
    int create(const char *path, uint32_t mode, void **fh_out) override;
    int read(void *fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) override;
    int write(void *fh, const void *buf, size_t size, uint64_t offset, size_t *bytes_written) override;
    int close(void *fh) override;
    int readdir(const char *path, std::vector<plyfs::PosixDirEntry> *out) override;
    int mkdir(const char *path, uint32_t mode) override;
    int unlink(const char *path) override;
    int rmdir(const char *path) override;
    int rename(const char *from, const char *to) override;
    int truncate(const char *path, uint64_t size) override;
    int ftruncate(void *fh, uint64_t size) override;
    int flush(void *fh) override;
    int fsync(void *fh, bool datasync) override;
    int chmod(const char *path, uint32_t mode) override;
    int chown(const char *path, uint32_t uid, uint32_t gid) override;
    int utimens(const char *path, int64_t atime_ns, int64_t mtime_ns) override;
    int statfs(plyfs::PosixStatVfs *out) override;
    int access(const char *path, int mask) override;
    int link(const char *target, const char *linkpath) override;
    int symlink(const char *target, const char *linkpath) override;
    int readlink(const char *path, std::string *target_out) override;
    bool is_readonly() const override { return opts_.read_only; }
    std::string root_utf8() const override;

private:
    struct PendingCall {
        std::mutex mu;
        std::condition_variable cv;
        bool done = false;
        int32_t wire_error = 0; // 0 or negative Linux errno
        std::vector<uint8_t> reply_body;
    };

    struct NodeEntry {
        uint64_t nodeid = 0;
        uint64_t generation = 0;
        uint64_t nlookup = 0;
        plyfs::PosixStat cached_stat{};
        bool has_stat = false;
        int64_t attr_expire_ns = 0;
    };

    struct OpenHandle {
        uint64_t nodeid = 0;
        uint64_t fh = 0;
        uint32_t open_flags = 0;
        std::string rel_path;
        bool writable = false;
    };

    void reader_loop();
    void handle_unsolicited_notify(int32_t notify_code, const std::vector<uint8_t> &body);
    void fail_all_pending(int32_t wire_err);
    void set_error(const std::string &msg);

    // Core async multiplexed RPC over the wire
    int send_request(uint32_t opcode,
                     uint64_t nodeid,
                     const void *payload,
                     size_t payload_len,
                     std::vector<uint8_t> *reply_out);
    bool send_oneway(uint32_t opcode,
                     uint64_t nodeid,
                     const void *payload,
                     size_t payload_len);

    // Path <-> Inode resolution & lifecycle
    int resolve_path(const char *path, uint64_t *nodeid_out, plyfs::PosixStat *stat_out = nullptr);
    int resolve_parent_and_name(const char *path,
                                uint64_t *parent_id_out,
                                std::string *parent_rel_out,
                                std::string *name_out);
    int lookup_child(uint64_t parent_id,
                     const std::string &child_rel,
                     const std::string &name,
                     uint64_t *nodeid_out,
                     plyfs::PosixStat *stat_out = nullptr);
    void record_lookup_locked(const std::string &rel, const FuseEntryOut &eo);
    void invalidate_path(const std::string &rel);
    void invalidate_subtree(const std::string &rel_prefix);
    void forget_all_nodes();

    int getattr_node(uint64_t nodeid, uint64_t fh, bool has_fh, plyfs::PosixStat *out);
    int setattr_node(uint64_t nodeid, const FuseSetattrIn &in, plyfs::PosixStat *out = nullptr);
    int readdir_impl(uint64_t dir_nodeid,
                     const std::string &dir_rel,
                     uint64_t dir_fh,
                     bool use_plus,
                     std::vector<plyfs::PosixDirEntry> *out);

    FuseWireOptions opts_;
    std::atomic<bool> connected_{false};
    std::atomic<bool> stop_reader_{false};
    std::atomic<uint64_t> next_unique_{1ULL};
    int64_t sock_ = -1;
    std::thread reader_thread_;

    // Negotiated peer capabilities
    uint32_t peer_major_ = 0;
    uint32_t peer_minor_ = 0;
    uint32_t peer_flags_ = 0;
    uint32_t peer_max_write_ = 131072u;
    std::atomic<bool> use_readdirplus_{true};
    std::atomic<bool> use_rename2_{true};
    std::atomic<bool> use_create_{true};
    std::atomic<bool> use_batch_forget_{true};

    // Transport write lock + demux table
    std::mutex send_mu_;
    std::mutex pending_mu_;
    std::unordered_map<uint64_t, std::shared_ptr<PendingCall>> pending_;

    // Dentry & inode table (root = "" -> nodeid 1)
    mutable std::mutex dentry_mu_;
    std::unordered_map<std::string, uint64_t> path_to_node_;
    std::unordered_map<uint64_t, NodeEntry> nodes_;

    // Stats & error
    mutable std::mutex stats_mu_;
    FuseWireStats stats_{};
    mutable std::mutex err_mu_;
    std::string last_error_;
};

/// Convenience factory: parses `fusewire://...`, connects, and returns a ready `FuseWirePosixFs`.
std::unique_ptr<FuseWirePosixFs> open_fuse_wire_fs(const std::string &uri_utf8,
                                                   bool read_only,
                                                   std::string *error_out = nullptr);

} // namespace plyfs_fuse_wire
