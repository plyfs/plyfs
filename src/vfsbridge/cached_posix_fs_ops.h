#pragma once

#include "posix_backend_adapter.h"
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <list>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace plyfs {

struct PosixCacheConfig {
    size_t meta_capacity = 16384;
    size_t handle_capacity = 256;
    size_t data_max_bytes = 256ull * 1024ull * 1024ull;
    size_t data_max_per_file = 32ull * 1024ull * 1024ull;
};

struct PosixCacheStats {
    uint64_t meta_hits = 0;
    uint64_t meta_misses = 0;
    uint64_t handle_hits = 0;
    uint64_t handle_misses = 0;
    uint64_t data_hits = 0;
    uint64_t data_misses = 0;
    size_t cached_data_bytes = 0;
    size_t meta_entries = 0;
    size_t handle_entries = 0;
    size_t data_entries = 0;
};

/**
 * 通用三层只读 LRU 缓存装饰器（FA14.05）。
 *
 * 仅当 inner->is_readonly() == true 时启用 metadata / open-handle / data 三层缓存；
 * 对可写后端自动旁路透传，避免脏读或句柄占用。
 */
class VFSBRIDGE_API CachedPosixFsOps final : public PosixFsOps {
public:
    explicit CachedPosixFsOps(std::unique_ptr<PosixFsOps> inner,
                              PosixCacheConfig config = {});
    ~CachedPosixFsOps() override;

    PosixCacheStats cache_stats() const;
    void clear_cache();
    size_t trim_idle_ms(uint64_t idle_ms);
    void configure_cache(const BackendCacheHints &hints) override;
    void trim_idle_caches(uint64_t idle_sec) override;

    int stat(const char *path, PosixStat *out) override;
    int open(const char *path, bool writeable, void **fh_out) override;
    int create(const char *path, uint32_t mode, void **fh_out) override;
    int read(void *fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) override;
    int write(void *fh, const void *buf, size_t size, uint64_t offset, size_t *bytes_written) override;
    int close(void *fh) override;
    int readdir(const char *path, std::vector<PosixDirEntry> *out) override;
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
    int statfs(PosixStatVfs *out) override;
    int access(const char *path, int mask) override;
    int link(const char *target, const char *linkpath) override;
    int symlink(const char *target, const char *linkpath) override;
    int readlink(const char *path, std::string *target_out) override;

    bool is_readonly() const override;
    std::string root_utf8() const override;

private:
    struct PooledHandle {
        std::shared_ptr<PosixFsOps> owner;
        void *inner_fh = nullptr;
        std::mutex io_mu;
        ~PooledHandle() {
            if (owner && inner_fh) {
                owner->close(inner_fh);
                inner_fh = nullptr;
            }
        }
    };

    struct OpenHandle {
        std::string path;
        std::shared_ptr<PooledHandle> pooled;
        std::atomic<uint64_t> known_size{0};
        std::atomic<bool> has_known_size{false};
    };

    struct MetaEntry {
        PosixStat st{};
        std::list<std::string>::iterator lru_it;
        uint64_t last_access_ms = 0;
    };

    struct HandlePoolEntry {
        std::shared_ptr<PooledHandle> pooled;
        std::list<std::string>::iterator lru_it;
        uint64_t last_access_ms = 0;
    };

    struct DataEntry {
        std::vector<uint8_t> bytes;
        std::list<std::string>::iterator lru_it;
        uint64_t last_access_ms = 0;
    };

    bool caching_enabled() const noexcept {
        return inner_ && inner_->is_readonly();
    }

    static uint64_t monotonic_ms() noexcept;
    static std::string normalize_key(const char *path);
    void evict_data_if_needed(size_t incoming);

    std::shared_ptr<PosixFsOps> inner_;
    PosixCacheConfig config_;
    mutable std::mutex mu_;
    PosixCacheStats stats_;

    std::list<std::string> meta_lru_;
    std::unordered_map<std::string, MetaEntry> meta_map_;

    std::list<std::string> handle_lru_;
    std::unordered_map<std::string, HandlePoolEntry> handle_map_;

    std::list<std::string> data_lru_;
    std::unordered_map<std::string, DataEntry> data_map_;
    size_t data_bytes_ = 0;
};

} // namespace plyfs
