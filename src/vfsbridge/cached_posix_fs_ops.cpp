#include "cached_posix_fs_ops.h"
#include "plyfs_path.h"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>

namespace plyfs {

CachedPosixFsOps::CachedPosixFsOps(std::unique_ptr<PosixFsOps> inner,
                                   PosixCacheConfig config)
    : inner_(std::move(inner)), config_(config) {}

CachedPosixFsOps::~CachedPosixFsOps() {
    clear_cache();
}

std::string CachedPosixFsOps::normalize_key(const char *path) {
    if (!path) return {};
    std::string out;
    if (!sanitize_relative_vfs_path(path, &out, /*enforce_windows_rules=*/false)) {
        return {};
    }
    return out;
}

uint64_t CachedPosixFsOps::monotonic_ms() noexcept {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
}

PosixCacheStats CachedPosixFsOps::cache_stats() const {
    std::lock_guard<std::mutex> lk(mu_);
    PosixCacheStats copy = stats_;
    copy.cached_data_bytes = data_bytes_;
    copy.meta_entries = meta_map_.size();
    copy.handle_entries = handle_map_.size();
    copy.data_entries = data_map_.size();
    return copy;
}

size_t CachedPosixFsOps::trim_idle_ms(uint64_t idle_ms) {
    if (idle_ms == 0) {
        size_t total = 0;
        {
            std::lock_guard<std::mutex> lk(mu_);
            total = meta_map_.size() + handle_map_.size() + data_map_.size();
        }
        clear_cache();
        return total;
    }

    const uint64_t now = monotonic_ms();
    std::vector<std::shared_ptr<PooledHandle>> to_close;
    size_t evicted = 0;
    {
        std::lock_guard<std::mutex> lk(mu_);
        while (!data_lru_.empty()) {
            const std::string &victim = data_lru_.back();
            auto it = data_map_.find(victim);
            if (it == data_map_.end()) {
                data_lru_.pop_back();
                continue;
            }
            if (now >= it->second.last_access_ms &&
                (now - it->second.last_access_ms) >= idle_ms) {
                data_bytes_ = (data_bytes_ >= it->second.bytes.size())
                    ? (data_bytes_ - it->second.bytes.size())
                    : 0;
                data_map_.erase(it);
                data_lru_.pop_back();
                ++evicted;
            } else {
                break;
            }
        }
        while (!handle_lru_.empty()) {
            const std::string &victim = handle_lru_.back();
            auto it = handle_map_.find(victim);
            if (it == handle_map_.end()) {
                handle_lru_.pop_back();
                continue;
            }
            if (now >= it->second.last_access_ms &&
                (now - it->second.last_access_ms) >= idle_ms) {
                to_close.push_back(std::move(it->second.pooled));
                handle_map_.erase(it);
                handle_lru_.pop_back();
                ++evicted;
            } else {
                break;
            }
        }
        while (!meta_lru_.empty()) {
            const std::string &victim = meta_lru_.back();
            auto it = meta_map_.find(victim);
            if (it == meta_map_.end()) {
                meta_lru_.pop_back();
                continue;
            }
            if (now >= it->second.last_access_ms &&
                (now - it->second.last_access_ms) >= idle_ms) {
                meta_map_.erase(it);
                meta_lru_.pop_back();
                ++evicted;
            } else {
                break;
            }
        }
    }
    return evicted;
}

void CachedPosixFsOps::configure_cache(const BackendCacheHints &hints) {
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (hints.prefer_zero_data_cache) {
            config_.data_max_bytes = 0;
            data_map_.clear();
            data_lru_.clear();
            data_bytes_ = 0;
        } else if (hints.has_data_cache_mb) {
            const size_t cap = hints.data_cache_mb * 1024ULL * 1024ULL;
            config_.data_max_bytes = cap;
            if (cap == 0) {
                data_map_.clear();
                data_lru_.clear();
                data_bytes_ = 0;
            } else {
                evict_data_if_needed(0);
            }
        }
    }
    if (inner_) {
        inner_->configure_cache(hints);
    }
}

void CachedPosixFsOps::trim_idle_caches(uint64_t idle_sec) {
    trim_idle_ms(idle_sec * 1000ULL);
    if (inner_) {
        inner_->trim_idle_caches(idle_sec);
    }
}

void CachedPosixFsOps::clear_cache() {
    std::vector<std::shared_ptr<PooledHandle>> to_close;
    {
        std::lock_guard<std::mutex> lk(mu_);
        meta_map_.clear();
        meta_lru_.clear();
        to_close.reserve(handle_map_.size());
        for (auto &kv : handle_map_) {
            to_close.push_back(std::move(kv.second.pooled));
        }
        handle_map_.clear();
        handle_lru_.clear();
        data_map_.clear();
        data_lru_.clear();
        data_bytes_ = 0;
    }
}

void CachedPosixFsOps::evict_data_if_needed(size_t incoming) {
    while (!data_lru_.empty() &&
           (data_bytes_ + incoming > config_.data_max_bytes)) {
        const std::string victim = data_lru_.back();
        data_lru_.pop_back();
        auto it = data_map_.find(victim);
        if (it != data_map_.end()) {
            data_bytes_ -= it->second.bytes.size();
            data_map_.erase(it);
        }
    }
}

int CachedPosixFsOps::stat(const char *path, PosixStat *out) {
    if (!inner_) return EIO;
    std::string key;
    if (!path || !sanitize_relative_vfs_path(path, &key, false)) return EINVAL;
    if (!caching_enabled())
        return inner_->stat(key.c_str(), out);
    const uint64_t now = monotonic_ms();
    {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = meta_map_.find(key);
        if (it != meta_map_.end()) {
            it->second.last_access_ms = now;
            meta_lru_.splice(meta_lru_.begin(), meta_lru_, it->second.lru_it);
            ++stats_.meta_hits;
            if (out) *out = it->second.st;
            return 0;
        }
        ++stats_.meta_misses;
    }

    PosixStat st{};
    const int rc = inner_->stat(key.c_str(), &st);
    if (rc != 0)
        return rc;

    if (config_.meta_capacity > 0) {
        const uint64_t store_now = monotonic_ms();
        std::lock_guard<std::mutex> lk(mu_);
        auto it = meta_map_.find(key);
        if (it == meta_map_.end()) {
            if (meta_map_.size() >= config_.meta_capacity && !meta_lru_.empty()) {
                const std::string victim = meta_lru_.back();
                meta_lru_.pop_back();
                meta_map_.erase(victim);
            }
            meta_lru_.push_front(key);
            meta_map_[key] = MetaEntry{st, meta_lru_.begin(), store_now};
        } else {
            it->second.st = st;
            it->second.last_access_ms = store_now;
            meta_lru_.splice(meta_lru_.begin(), meta_lru_, it->second.lru_it);
        }
    }
    if (out) *out = st;
    return 0;
}

int CachedPosixFsOps::open(const char *path, bool writeable, void **fh_out) {
    if (!inner_) return EIO;
    if (!fh_out) return EINVAL;
    *fh_out = nullptr;
    std::string key;
    if (!path || !sanitize_relative_vfs_path(path, &key, false)) return EINVAL;
    if (writeable && inner_->is_readonly())
        return EROFS;
    if (!caching_enabled())
        return inner_->open(key.c_str(), writeable, fh_out);

    std::shared_ptr<PooledHandle> pooled;
    uint64_t known_size = 0;
    bool has_size = false;

    const uint64_t now = monotonic_ms();
    {
        std::lock_guard<std::mutex> lk(mu_);
        auto mit = meta_map_.find(key);
        if (mit != meta_map_.end() && !mit->second.st.is_dir) {
            known_size = mit->second.st.size;
            has_size = true;
        }
        auto hit = handle_map_.find(key);
        if (hit != handle_map_.end()) {
            hit->second.last_access_ms = now;
            handle_lru_.splice(handle_lru_.begin(), handle_lru_, hit->second.lru_it);
            pooled = hit->second.pooled;
            ++stats_.handle_hits;
        } else {
            ++stats_.handle_misses;
        }
    }

    std::shared_ptr<PooledHandle> evicted;
    if (!pooled) {
        void *raw_fh = nullptr;
        const int rc = inner_->open(key.c_str(), false, &raw_fh);
        if (rc != 0)
            return rc;
        auto fresh = std::make_shared<PooledHandle>();
        fresh->owner = inner_;
        fresh->inner_fh = raw_fh;
        pooled = fresh;

        if (config_.handle_capacity > 0) {
            const uint64_t store_now = monotonic_ms();
            std::lock_guard<std::mutex> lk(mu_);
            auto hit = handle_map_.find(key);
            if (hit == handle_map_.end()) {
                if (handle_map_.size() >= config_.handle_capacity && !handle_lru_.empty()) {
                    const std::string victim = handle_lru_.back();
                    handle_lru_.pop_back();
                    auto vit = handle_map_.find(victim);
                    if (vit != handle_map_.end()) {
                        evicted = std::move(vit->second.pooled);
                        handle_map_.erase(vit);
                    }
                }
                handle_lru_.push_front(key);
                handle_map_[key] = HandlePoolEntry{pooled, handle_lru_.begin(), store_now};
            }
        }
    }
    // 锁外释放被淘汰的 pooled handle
    evicted.reset();

    auto *oh = new OpenHandle();
    oh->path = key;
    oh->pooled = std::move(pooled);
    oh->known_size.store(known_size, std::memory_order_relaxed);
    oh->has_known_size.store(has_size, std::memory_order_release);
    *fh_out = oh;
    return 0;
}

int CachedPosixFsOps::create(const char *path, uint32_t mode, void **fh_out) {
    if (!inner_) return EIO;
    if (!fh_out) return EINVAL;
    *fh_out = nullptr;
    if (inner_->is_readonly()) return EROFS;
    std::string key;
    if (!path || !sanitize_relative_vfs_path(path, &key, false)) return EINVAL;
    return inner_->create(key.c_str(), mode, fh_out);
}

int CachedPosixFsOps::read(void *fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) {
    if (bytes_read) *bytes_read = 0;
    if (!inner_) return EIO;
    if (size > 0 && !buf) return EINVAL;
    if (!caching_enabled())
        return inner_->read(fh, buf, size, offset, bytes_read);

    auto *oh = static_cast<OpenHandle *>(fh);
    if (!oh || !oh->pooled || !oh->pooled->inner_fh)
        return EBADF;
    if (size == 0)
        return 0;

    // 1. 尝试命中 data LRU 缓存（同时在锁内快照容量阈值，避免与 configure_cache 竞争）
    size_t data_max_bytes_snap = 0;
    size_t data_max_per_file_snap = 0;
    {
        const uint64_t now = monotonic_ms();
        std::lock_guard<std::mutex> lk(mu_);
        data_max_bytes_snap = config_.data_max_bytes;
        data_max_per_file_snap = config_.data_max_per_file;
        auto it = data_map_.find(oh->path);
        if (it != data_map_.end()) {
            it->second.last_access_ms = now;
            data_lru_.splice(data_lru_.begin(), data_lru_, it->second.lru_it);
            ++stats_.data_hits;
            const auto &vec = it->second.bytes;
            if (offset >= vec.size()) {
                if (bytes_read) *bytes_read = 0;
                return 0;
            }
            const size_t avail = std::min<size_t>(size, vec.size() - static_cast<size_t>(offset));
            std::memcpy(buf, vec.data() + offset, avail);
            if (bytes_read) *bytes_read = avail;
            return 0;
        }
        ++stats_.data_misses;
    }

    // 2. 未命中：若文件大小已知且 <= data_max_per_file，整文件预加载入 data cache
    bool have_size = oh->has_known_size.load(std::memory_order_acquire);
    uint64_t file_size = have_size ? oh->known_size.load(std::memory_order_relaxed) : 0;
    if (!have_size) {
        PosixStat st{};
        if (stat(oh->path.c_str(), &st) == 0 && !st.is_dir) {
            file_size = st.size;
            oh->known_size.store(file_size, std::memory_order_relaxed);
            oh->has_known_size.store(true, std::memory_order_release);
            have_size = true;
        }
    }

    if (have_size && file_size > 0 &&
        file_size <= data_max_per_file_snap &&
        file_size <= data_max_bytes_snap) {
        const size_t expected_size = static_cast<size_t>(file_size);
        std::vector<uint8_t> full(expected_size);
        size_t total_rd = 0;
        {
            std::lock_guard<std::mutex> io_lk(oh->pooled->io_mu);
            while (total_rd < full.size()) {
                size_t chunk = 0;
                const int rc = inner_->read(oh->pooled->inner_fh,
                                            full.data() + total_rd,
                                            full.size() - total_rd,
                                            total_rd,
                                            &chunk);
                if (rc != 0)
                    return rc;
                if (chunk == 0)
                    break;
                total_rd += chunk;
            }
        }
        full.resize(total_rd);

        if (offset < full.size()) {
            const size_t take = std::min<size_t>(size, full.size() - static_cast<size_t>(offset));
            std::memcpy(buf, full.data() + offset, take);
            if (bytes_read) *bytes_read = take;
        }

        // 仅在完整读满预期大小时才写入缓存，防止短读截断被长期污染缓存
        if (total_rd == expected_size) {
            const uint64_t store_now = monotonic_ms();
            std::lock_guard<std::mutex> lk(mu_);
            if (config_.data_max_bytes >= full.size() &&
                data_map_.find(oh->path) == data_map_.end()) {
                evict_data_if_needed(full.size());
                data_bytes_ += full.size();
                data_lru_.push_front(oh->path);
                data_map_[oh->path] = DataEntry{std::move(full), data_lru_.begin(), store_now};
            }
        }
        return 0;
    }

    std::lock_guard<std::mutex> io_lk(oh->pooled->io_mu);
    return inner_->read(oh->pooled->inner_fh, buf, size, offset, bytes_read);
}

int CachedPosixFsOps::write(void *fh, const void *buf, size_t size, uint64_t offset, size_t *bytes_written) {
    if (!inner_) return EIO;
    if (inner_->is_readonly()) return EROFS;
    return inner_->write(fh, buf, size, offset, bytes_written);
}

int CachedPosixFsOps::close(void *fh) {
    if (!inner_) return EIO;
    if (!caching_enabled())
        return inner_->close(fh);
    auto *oh = static_cast<OpenHandle *>(fh);
    delete oh;
    return 0;
}

int CachedPosixFsOps::readdir(const char *path, std::vector<PosixDirEntry> *out) {
    if (!inner_) return EIO;
    std::string key;
    if (!path || !sanitize_relative_vfs_path(path, &key, false)) return EINVAL;
    const int rc = inner_->readdir(key.c_str(), out);
    if (rc == 0 && out) {
        size_t keep = 0;
        for (size_t i = 0; i < out->size(); ++i) {
            if (is_safe_vfs_entry_name((*out)[i].name, false)) {
                if (keep != i)
                    (*out)[keep] = std::move((*out)[i]);
                ++keep;
            }
        }
        out->resize(keep);
    }
    return rc;
}

int CachedPosixFsOps::mkdir(const char *path, uint32_t mode) {
    if (!inner_) return EIO;
    if (inner_->is_readonly()) return EROFS;
    std::string key;
    if (!path || !sanitize_relative_vfs_path(path, &key, false)) return EINVAL;
    return inner_->mkdir(key.c_str(), mode);
}

int CachedPosixFsOps::unlink(const char *path) {
    if (!inner_) return EIO;
    if (inner_->is_readonly()) return EROFS;
    std::string key;
    if (!path || !sanitize_relative_vfs_path(path, &key, false)) return EINVAL;
    return inner_->unlink(key.c_str());
}

int CachedPosixFsOps::rmdir(const char *path) {
    if (!inner_) return EIO;
    if (inner_->is_readonly()) return EROFS;
    std::string key;
    if (!path || !sanitize_relative_vfs_path(path, &key, false)) return EINVAL;
    return inner_->rmdir(key.c_str());
}

int CachedPosixFsOps::rename(const char *from, const char *to) {
    if (!inner_) return EIO;
    if (inner_->is_readonly()) return EROFS;
    std::string kf;
    std::string kt;
    if (!from || !to ||
        !sanitize_relative_vfs_path(from, &kf, false) ||
        !sanitize_relative_vfs_path(to, &kt, false)) {
        return EINVAL;
    }
    return inner_->rename(kf.c_str(), kt.c_str());
}

int CachedPosixFsOps::truncate(const char *path, uint64_t size) {
    if (!inner_) return EIO;
    if (inner_->is_readonly()) return EROFS;
    std::string key;
    if (!path || !sanitize_relative_vfs_path(path, &key, false)) return EINVAL;
    return inner_->truncate(key.c_str(), size);
}

int CachedPosixFsOps::ftruncate(void *fh, uint64_t size) {
    if (!inner_) return EIO;
    if (inner_->is_readonly()) return EROFS;
    if (!caching_enabled()) return inner_->ftruncate(fh, size);
    return EROFS;
}

int CachedPosixFsOps::flush(void *fh) {
    if (!inner_) return EIO;
    if (!caching_enabled()) return inner_->flush(fh);
    if (!fh) return 0;
    auto *oh = static_cast<OpenHandle *>(fh);
    if (!oh->pooled || !oh->pooled->inner_fh) return 0;
    std::lock_guard<std::mutex> io_lk(oh->pooled->io_mu);
    return inner_->flush(oh->pooled->inner_fh);
}

int CachedPosixFsOps::fsync(void *fh, bool datasync) {
    if (!inner_) return EIO;
    if (!caching_enabled()) return inner_->fsync(fh, datasync);
    if (!fh) return 0;
    auto *oh = static_cast<OpenHandle *>(fh);
    if (!oh->pooled || !oh->pooled->inner_fh) return 0;
    std::lock_guard<std::mutex> io_lk(oh->pooled->io_mu);
    return inner_->fsync(oh->pooled->inner_fh, datasync);
}

int CachedPosixFsOps::chmod(const char *path, uint32_t mode) {
    if (!inner_) return EIO;
    if (inner_->is_readonly()) return EROFS;
    std::string key;
    if (!path || !sanitize_relative_vfs_path(path, &key, false)) return EINVAL;
    return inner_->chmod(key.c_str(), mode);
}

int CachedPosixFsOps::chown(const char *path, uint32_t uid, uint32_t gid) {
    if (!inner_) return EIO;
    if (inner_->is_readonly()) return EROFS;
    std::string key;
    if (!path || !sanitize_relative_vfs_path(path, &key, false)) return EINVAL;
    return inner_->chown(key.c_str(), uid, gid);
}

int CachedPosixFsOps::utimens(const char *path, int64_t atime_ns, int64_t mtime_ns) {
    if (!inner_) return EIO;
    if (inner_->is_readonly()) return EROFS;
    std::string key;
    if (!path || !sanitize_relative_vfs_path(path, &key, false)) return EINVAL;
    return inner_->utimens(key.c_str(), atime_ns, mtime_ns);
}

int CachedPosixFsOps::statfs(PosixStatVfs *out) {
    if (!inner_) return EIO;
    return inner_->statfs(out);
}

int CachedPosixFsOps::access(const char *path, int mask) {
    if (!inner_) return EIO;
    std::string key;
    if (!path || !sanitize_relative_vfs_path(path, &key, false)) return EINVAL;
    return inner_->access(key.c_str(), mask);
}

int CachedPosixFsOps::link(const char *target, const char *linkpath) {
    if (!inner_) return EIO;
    if (inner_->is_readonly()) return EROFS;
    std::string kt;
    std::string kl;
    if (!target || !linkpath ||
        !sanitize_relative_vfs_path(target, &kt, false) ||
        !sanitize_relative_vfs_path(linkpath, &kl, false)) {
        return EINVAL;
    }
    return inner_->link(kt.c_str(), kl.c_str());
}

int CachedPosixFsOps::symlink(const char *target, const char *linkpath) {
    if (!inner_) return EIO;
    if (inner_->is_readonly()) return EROFS;
    std::string kl;
    if (!target || !linkpath || !sanitize_relative_vfs_path(linkpath, &kl, false)) {
        return EINVAL;
    }
    return inner_->symlink(target, kl.c_str());
}

int CachedPosixFsOps::readlink(const char *path, std::string *target_out) {
    if (!inner_) return EIO;
    std::string key;
    if (!path || !sanitize_relative_vfs_path(path, &key, false)) return EINVAL;
    return inner_->readlink(key.c_str(), target_out);
}

bool CachedPosixFsOps::is_readonly() const {
    return !inner_ || inner_->is_readonly();
}

std::string CachedPosixFsOps::root_utf8() const {
    return inner_ ? inner_->root_utf8() : std::string();
}

} // namespace plyfs
